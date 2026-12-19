// SPDX-FileCopyrightText: Copyright Orangebot, Inc. and Medplum contributors
// SPDX-License-Identifier: Apache-2.0
import { allOk, badRequest, DEFAULT_MAX_SEARCH_COUNT, forbidden, notFound, Operator } from '@medplum/core';
import type { FhirRequest, FhirResponse } from '@medplum/fhir-router';
import type { ClientApplication, Login, ProjectMembership, Reference } from '@medplum/fhirtypes';
import { getAuthenticatedContext } from '../../context';
import { getLogger } from '../../logger';
import { getGlobalSystemRepo } from '../repo';
import { minCursorBasedSearchPageSize } from '../search';
import { makeOperationDefinition } from './definitions';
import { buildOutputParameters, parseInputParameters } from './utils/parameters';

const operation = makeOperationDefinition(
  { scope: 'instance', resource: 'ClientApplication' },
  {
    name: 'clientapplication-revoke-logins',
    code: 'revoke-logins',
    parameter: [
      { use: 'in', name: 'patient', type: 'Reference', min: 1, max: '1' },
      { use: 'out', name: 'count', type: 'integer', min: 1, max: '1' },
    ],
  }
);

type RevokeLoginsParameters = {
  patient: Reference;
};

const PATIENT_REFERENCE = /^Patient\/[A-Za-z0-9\-.]{1,64}$/;

/**
 * Revokes every Login one patient holds for one ClientApplication, and no other.
 *
 * Endpoint - ClientApplication resource type
 *   [fhir base]/ClientApplication/:id/$revoke-logins
 *
 * This is how a project withdraws a patient's authorization of one app: the patient's other apps
 * and sessions keep working, and the app's logins for other patients are untouched. A revoked
 * Login refuses the refresh token grant, so the app gets no new access token after this returns.
 *
 * The caller must be a project admin. The client is read with the caller's repo, so a client in
 * another project is not found, and the patient must be a member of the client's project (a
 * ProjectMembership whose profile is the Patient), else not found as well: the operation answers
 * the same for "not in your project" and "does not exist".
 *
 * Login has no `client` or `membership` search parameter, so the patient's Logins are found by
 * their User and filtered here. Each is revoked with a patch, like `revokeUserLogins`, so a refresh
 * rotating its secret at the same time is not overwritten.
 *
 * @param req - The FHIR request.
 * @returns The FHIR response: Parameters with the number of Logins revoked.
 */
export async function revokeLoginsHandler(req: FhirRequest): Promise<FhirResponse> {
  const ctx = getAuthenticatedContext();
  if (!ctx.repo.isSuperAdmin() && !ctx.repo.isProjectAdmin()) {
    return [forbidden];
  }

  const params = parseInputParameters<RevokeLoginsParameters>(operation, req);
  const patientRef = params.patient?.reference;
  if (!patientRef || !PATIENT_REFERENCE.test(patientRef)) {
    return [badRequest('Patient must be a reference to a Patient', 'patient')];
  }

  // Read as the caller: a client the caller can't read (another project) is not found
  const client = await ctx.repo.readResource<ClientApplication>('ClientApplication', req.params.id);

  // The caller's copy has no meta.project (it is returned only in extended mode), so the
  // project comes from the system's copy of the same client
  const systemRepo = getGlobalSystemRepo();
  const projectId = (await systemRepo.readResource<ClientApplication>('ClientApplication', client.id)).meta?.project;
  if (!projectId) {
    return [notFound];
  }

  const membership = await systemRepo.searchOne<ProjectMembership>({
    resourceType: 'ProjectMembership',
    filters: [
      { code: 'project', operator: Operator.EQUALS, value: 'Project/' + projectId },
      { code: 'profile', operator: Operator.EQUALS, value: patientRef },
    ],
  });
  if (!membership?.user?.reference) {
    return [notFound];
  }

  const clientRef = 'ClientApplication/' + client.id;
  const membershipRef = 'ProjectMembership/' + membership.id;
  let count = 0;

  // Ascending _lastUpdated uses cursor pagination. A revoked Login is revisited once after the
  // cursor and skipped by the revoked check, so it is counted once.
  await systemRepo.processAllResources<Login>(
    {
      resourceType: 'Login',
      filters: [{ code: 'user', operator: Operator.EQUALS, value: membership.user.reference }],
      sortRules: [{ code: '_lastUpdated' }],
      count: Math.max(DEFAULT_MAX_SEARCH_COUNT, minCursorBasedSearchPageSize),
    },
    async (login) => {
      if (login.revoked || login.client?.reference !== clientRef || login.membership?.reference !== membershipRef) {
        return;
      }
      await systemRepo.patchResource<Login>('Login', login.id, [{ op: 'add', path: '/revoked', value: true }]);
      count++;
    }
  );

  getLogger().info('Revoked client logins for patient', {
    clientId: client.id,
    membershipId: membership.id,
    count,
  });
  return [allOk, buildOutputParameters(operation, { count })];
}
