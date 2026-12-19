// SPDX-FileCopyrightText: Copyright Orangebot, Inc. and Medplum contributors
// SPDX-License-Identifier: Apache-2.0
import type { WithId } from '@medplum/core';
import { ContentType } from '@medplum/core';
import type { ClientApplication, Login, Parameters, Project } from '@medplum/fhirtypes';
import express from 'express';
import { randomUUID } from 'node:crypto';
import request from 'supertest';
import { inviteUser } from '../../admin/invite';
import { initApp, shutdownApp } from '../../app';
import { loadTestConfig } from '../../config/loader';
import { addTestUser, createTestProject, withTestContext } from '../../test.setup';
import { getGlobalSystemRepo } from '../repo';

describe('ClientApplication $revoke-logins', () => {
  const app = express();
  let project: WithId<Project>;
  let adminAccessToken: string;
  let appA: WithId<ClientApplication>;
  let appB: WithId<ClientApplication>;

  beforeAll(async () => {
    const config = await loadTestConfig();
    await initApp(app, config);

    // The backend: a project admin client, signed in with client credentials
    ({ project, accessToken: adminAccessToken } = await createTestProject({
      withAccessToken: true,
      withClient: true,
      membership: { admin: true },
    }));

    const systemRepo = getGlobalSystemRepo();
    // One after the other: the system repo refuses a second write during the first one's transaction
    const createApp = (name: string): Promise<WithId<ClientApplication>> =>
      withTestContext(() =>
        systemRepo.createResource<ClientApplication>({
          resourceType: 'ClientApplication',
          meta: { project: project.id },
          name,
          redirectUris: ['https://example.com/'],
        })
      );
    appA = await createApp('App A');
    appB = await createApp('App B');
  });

  afterAll(async () => {
    await shutdownApp();
  });

  async function addPatient(): Promise<{ patientId: string; email: string; password: string }> {
    const email = randomUUID() + '@example.com';
    const password = randomUUID();
    const { profile } = await withTestContext(() =>
      inviteUser({
        project,
        resourceType: 'Patient',
        firstName: 'Pat',
        lastName: 'Ient',
        email,
        password,
        sendEmail: false,
      })
    );
    return { patientId: profile.id, email, password };
  }

  // Signs the patient in to the app and returns the refresh token and the Login id
  async function signIn(
    client: ClientApplication,
    email: string,
    password: string
  ): Promise<{ refreshToken: string; loginId: string }> {
    const res = await request(app).post('/auth/login').type('json').send({
      email,
      password,
      clientId: client.id,
      scope: 'openid offline_access',
      codeChallenge: 'xyz',
      codeChallengeMethod: 'plain',
    });
    expect(res).toHaveStatus(200);
    expect(res.body.code).toBeDefined();

    const res2 = await request(app).post('/oauth2/token').type('form').send({
      grant_type: 'authorization_code',
      code: res.body.code,
      code_verifier: 'xyz',
    });
    expect(res2).toHaveStatus(200);
    expect(res2.body.refresh_token).toBeDefined();
    return { refreshToken: res2.body.refresh_token, loginId: res.body.login };
  }

  function refresh(refreshToken: string): request.Test {
    return request(app).post('/oauth2/token').type('form').send({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    });
  }

  function revokeLogins(clientId: string, patientId: string, accessToken = adminAccessToken): request.Test {
    return request(app)
      .post(`/fhir/R4/ClientApplication/${clientId}/$revoke-logins`)
      .set('Authorization', 'Bearer ' + accessToken)
      .set('Content-Type', ContentType.FHIR_JSON)
      .send({
        resourceType: 'Parameters',
        parameter: [{ name: 'patient', valueReference: { reference: 'Patient/' + patientId } }],
      } satisfies Parameters);
  }

  function countOf(body: Parameters): number | undefined {
    return body.parameter?.find((p) => p.name === 'count')?.valueInteger;
  }

  test("Revokes only that patient's logins for that client", async () => {
    const alice = await addPatient();
    const bob = await addPatient();

    const aliceA1 = await signIn(appA, alice.email, alice.password);
    const aliceA2 = await signIn(appA, alice.email, alice.password);
    const aliceB = await signIn(appB, alice.email, alice.password);
    const bobA = await signIn(appA, bob.email, bob.password);

    const res = await revokeLogins(appA.id, alice.patientId);
    expect(res).toHaveStatus(200);
    expect(countOf(res.body)).toBe(2);

    // Alice's logins for App A are revoked, so their refresh tokens no longer work
    for (const { refreshToken } of [aliceA1, aliceA2]) {
      const res2 = await refresh(refreshToken);
      expect(res2).toHaveStatus(400);
      expect(res2.body.error).toBe('invalid_grant');
      expect(res2.body.error_description).toBe('Token revoked');
    }

    // Alice's other app, and Bob's login for App A, still work
    for (const { refreshToken } of [aliceB, bobA]) {
      const res3 = await refresh(refreshToken);
      expect(res3).toHaveStatus(200);
      expect(res3.body.access_token).toBeDefined();
    }
  });

  test('Already revoked logins are not counted again', async () => {
    const carol = await addPatient();
    await signIn(appA, carol.email, carol.password);

    const res = await revokeLogins(appA.id, carol.patientId);
    expect(res).toHaveStatus(200);
    expect(countOf(res.body)).toBe(1);

    const res2 = await revokeLogins(appA.id, carol.patientId);
    expect(res2).toHaveStatus(200);
    expect(countOf(res2.body)).toBe(0);
  });

  test('A patient with no logins for the client revokes nothing', async () => {
    const dave = await addPatient();
    const daveB = await signIn(appB, dave.email, dave.password);

    const res = await revokeLogins(appA.id, dave.patientId);
    expect(res).toHaveStatus(200);
    expect(countOf(res.body)).toBe(0);

    const login = await getGlobalSystemRepo().readResource<Login>('Login', daveB.loginId);
    expect(login.revoked).toBeFalsy();
  });

  test('Non-admin refused', async () => {
    const erin = await addPatient();
    const erinA = await signIn(appA, erin.email, erin.password);
    const { accessToken } = await withTestContext(() => addTestUser(project));

    const res = await revokeLogins(appA.id, erin.patientId, accessToken);
    expect(res).toHaveStatus(403);

    const login = await getGlobalSystemRepo().readResource<Login>('Login', erinA.loginId);
    expect(login.revoked).toBeFalsy();
  });

  test('Client in another project is not found', async () => {
    const frank = await addPatient();
    const { client: otherClient } = await createTestProject({ withClient: true });

    const res = await revokeLogins(otherClient.id, frank.patientId);
    expect(res).toHaveStatus(404);
  });

  test("Another project's admin is not found, and revokes nothing", async () => {
    const grace = await addPatient();
    const graceA = await signIn(appA, grace.email, grace.password);
    const { accessToken: otherAdminToken } = await createTestProject({
      withAccessToken: true,
      withClient: true,
      membership: { admin: true },
    });

    const res = await revokeLogins(appA.id, grace.patientId, otherAdminToken);
    expect(res).toHaveStatus(404);

    const login = await getGlobalSystemRepo().readResource<Login>('Login', graceA.loginId);
    expect(login.revoked).toBeFalsy();
  });

  test('Patient outside the client project is not found', async () => {
    const res = await revokeLogins(appA.id, randomUUID());
    expect(res).toHaveStatus(404);
  });

  test('Patient must be a Patient reference', async () => {
    const res = await request(app)
      .post(`/fhir/R4/ClientApplication/${appA.id}/$revoke-logins`)
      .set('Authorization', 'Bearer ' + adminAccessToken)
      .set('Content-Type', ContentType.FHIR_JSON)
      .send({
        resourceType: 'Parameters',
        parameter: [{ name: 'patient', valueReference: { reference: 'Practitioner/' + randomUUID() } }],
      } satisfies Parameters);
    expect(res).toHaveStatus(400);
  });
});
