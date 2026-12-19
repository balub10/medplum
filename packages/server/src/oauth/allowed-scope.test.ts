// SPDX-FileCopyrightText: Copyright Orangebot, Inc. and Medplum contributors
// SPDX-License-Identifier: Apache-2.0
import type { WithId } from '@medplum/core';
import type { ClientApplication, Project } from '@medplum/fhirtypes';
import express from 'express';
import { randomUUID } from 'node:crypto';
import { URL, URLSearchParams } from 'node:url';
import request from 'supertest';
import { inviteUser } from '../admin/invite';
import { initApp, shutdownApp } from '../app';
import { loadTestConfig } from '../config/loader';
import { getGlobalSystemRepo } from '../fhir/repo';
import { createTestProject, withTestContext } from '../test.setup';
import { isClientScopeAllowed } from './utils';

const APPROVED = [
  'openid',
  'fhirUser',
  'launch/patient',
  'offline_access',
  'patient/Observation.rs',
  'patient/Patient.rs',
];

describe('isClientScopeAllowed', () => {
  const client = { resourceType: 'ClientApplication', allowedScope: APPROVED } as ClientApplication;

  test.each([
    ['No client', undefined, 'patient/*.cruds', true],
    ['No list', { resourceType: 'ClientApplication' }, 'patient/*.cruds', true],
    ['Exact list', client, APPROVED.join(' '), true],
    ['Subset', client, 'openid patient/Observation.rs', true],
    ['Narrower interactions', client, 'patient/Observation.r', true],
    ['v1 read normalized', client, 'patient/Observation.read', true],
    ['Narrower by parameter', client, 'patient/Observation.rs?category=laboratory', true],
    ['Wider interactions', client, 'patient/Observation.cruds', false],
    ['Other resource type', client, 'patient/Condition.rs', false],
    ['Wildcard resource type', client, 'patient/*.rs', false],
    ['Other permission type', client, 'user/Observation.rs', false],
    ['Unlisted non-SMART term', client, 'patient/Observation.rs launch', false],
    ['openid alone is unrestricted', client, 'openid', false],
    ['Empty scope', client, '', false],
    ['Missing scope', client, undefined, false],
  ] as const)('%s', (_name, c, scope, expected) => {
    expect(isClientScopeAllowed(c, scope)).toBe(expected);
  });

  test('Listed parameter must match exactly', () => {
    const labs = {
      resourceType: 'ClientApplication',
      allowedScope: ['patient/Observation.rs?category=laboratory'],
    } as ClientApplication;
    expect(isClientScopeAllowed(labs, 'patient/Observation.rs?category=laboratory')).toBe(true);
    expect(isClientScopeAllowed(labs, 'patient/Observation.rs?category=vital-signs')).toBe(false);
    expect(isClientScopeAllowed(labs, 'patient/Observation.rs')).toBe(false);
  });

  test('system/ covers user/, not patient/', () => {
    const backend = { resourceType: 'ClientApplication', allowedScope: ['system/Observation.rs'] } as ClientApplication;
    expect(isClientScopeAllowed(backend, 'user/Observation.rs')).toBe(true);
    expect(isClientScopeAllowed(backend, 'patient/Observation.rs')).toBe(false);
  });
});

describe('ClientApplication allowedScope', () => {
  const app = express();
  const email = randomUUID() + '@example.com';
  const password = randomUUID();
  let project: WithId<Project>;

  beforeAll(async () => {
    const config = await loadTestConfig();
    await initApp(app, config);
    ({ project } = await createTestProject());
    await withTestContext(() =>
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
  });

  afterAll(async () => {
    await shutdownApp();
  });

  async function createClient(allowedScope?: string[]): Promise<WithId<ClientApplication>> {
    return withTestContext(() =>
      getGlobalSystemRepo().createResource<ClientApplication>({
        resourceType: 'ClientApplication',
        meta: { project: project.id },
        name: 'SMART App',
        redirectUris: ['https://example.com/'],
        allowedScope,
      })
    );
  }

  async function setAllowedScope(client: WithId<ClientApplication>, allowedScope: string[]): Promise<void> {
    const systemRepo = getGlobalSystemRepo();
    await withTestContext(async () => {
      const current = await systemRepo.readResource<ClientApplication>('ClientApplication', client.id);
      await systemRepo.updateResource<ClientApplication>({ ...current, allowedScope });
    });
  }

  function authorize(client: ClientApplication, scope: string): request.Test {
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: client.id as string,
      redirect_uri: 'https://example.com/',
      scope,
      state: 'abc',
      code_challenge: 'xyz',
      code_challenge_method: 'plain',
    });
    return request(app).get('/oauth2/authorize?' + params.toString());
  }

  function signIn(client: ClientApplication, scope: string): request.Test {
    return request(app).post('/auth/login').type('json').send({
      email,
      password,
      clientId: client.id,
      scope,
      codeChallenge: 'xyz',
      codeChallengeMethod: 'plain',
    });
  }

  function exchangeCode(code: string): request.Test {
    return request(app).post('/oauth2/token').type('form').send({
      grant_type: 'authorization_code',
      code,
      code_verifier: 'xyz',
    });
  }

  function refresh(refreshToken: string): request.Test {
    return request(app).post('/oauth2/token').type('form').send({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    });
  }

  describe('Authorize', () => {
    test('Scope within the list starts a login', async () => {
      const client = await createClient(APPROVED);
      const res = await authorize(client, 'openid patient/Observation.rs');
      expect(res).toHaveStatus(302);
      expect(new URL(res.headers.location).searchParams.get('error')).toBeNull();
    });

    test('Scope outside the list is refused with invalid_scope', async () => {
      const client = await createClient(APPROVED);
      const res = await authorize(client, 'openid patient/Condition.rs');
      expect(res).toHaveStatus(302);
      const location = new URL(res.headers.location);
      expect(location.origin + location.pathname).toBe('https://example.com/');
      expect(location.searchParams.get('error')).toBe('invalid_scope');
      expect(location.searchParams.get('state')).toBe('abc');
    });

    test('No list is unchanged', async () => {
      const client = await createClient();
      const res = await authorize(client, 'openid patient/Condition.rs');
      expect(res).toHaveStatus(302);
      expect(new URL(res.headers.location).searchParams.get('error')).toBeNull();
    });
  });

  test('Sign in refused for a scope outside the list', async () => {
    const client = await createClient(APPROVED);
    const res = await signIn(client, 'openid patient/Condition.rs');
    expect(res).toHaveStatus(400);
    expect(res.body.issue?.[0]?.details?.text).toBe('Invalid scope');
  });

  test('Scope selection refused for a scope the list no longer allows', async () => {
    const client = await createClient(APPROVED);
    const res = await signIn(client, 'openid patient/Observation.rs patient/Patient.rs');
    expect(res).toHaveStatus(200);

    await setAllowedScope(client, ['openid', 'patient/Observation.rs']);
    const res2 = await request(app)
      .post('/auth/scope')
      .type('json')
      .send({ login: res.body.login, scope: 'openid patient/Patient.rs' });
    expect(res2).toHaveStatus(400);
    expect(res2.body.issue?.[0]?.details?.text).toBe('Invalid scope');

    const res3 = await request(app)
      .post('/auth/scope')
      .type('json')
      .send({ login: res.body.login, scope: 'openid patient/Observation.rs' });
    expect(res3).toHaveStatus(200);
  });

  test('Code exchange refused when the list is narrowed after sign in', async () => {
    const client = await createClient(APPROVED);
    const res = await signIn(client, 'openid patient/Observation.rs patient/Patient.rs');
    expect(res).toHaveStatus(200);

    await setAllowedScope(client, ['openid', 'patient/Observation.rs']);
    const res2 = await exchangeCode(res.body.code);
    expect(res2).toHaveStatus(400);
    expect(res2.body.error).toBe('invalid_scope');
    expect(res2.body.access_token).toBeUndefined();
  });

  test('Code exchange and refresh within the list succeed', async () => {
    const client = await createClient(APPROVED);
    const res = await signIn(client, 'openid offline_access patient/Observation.rs');
    expect(res).toHaveStatus(200);
    const res2 = await exchangeCode(res.body.code);
    expect(res2).toHaveStatus(200);
    expect(res2.body.scope).toBe('openid offline_access patient/Observation.rs');

    const res3 = await refresh(res2.body.refresh_token);
    expect(res3).toHaveStatus(200);
    expect(res3.body.scope).toBe('openid offline_access patient/Observation.rs');
  });

  test('Refresh refused when the list is narrowed, without consuming the refresh token', async () => {
    const client = await createClient(APPROVED);
    const res = await signIn(client, 'openid offline_access patient/Observation.rs patient/Patient.rs');
    expect(res).toHaveStatus(200);
    const res2 = await exchangeCode(res.body.code);
    expect(res2).toHaveStatus(200);

    await setAllowedScope(client, ['openid', 'offline_access', 'patient/Observation.rs']);
    const res3 = await refresh(res2.body.refresh_token);
    expect(res3).toHaveStatus(400);
    expect(res3.body.error).toBe('invalid_scope');
    expect(res3.body.access_token).toBeUndefined();

    // The refused refresh did not rotate the secret
    await setAllowedScope(client, APPROVED);
    const res4 = await refresh(res2.body.refresh_token);
    expect(res4).toHaveStatus(200);
  });

  describe('Client credentials', () => {
    test('Scope within the list succeeds', async () => {
      const { client } = await createTestProject({
        withClient: true,
        client: { allowedScope: ['system/Observation.rs'] },
      });
      const res = await request(app).post('/oauth2/token').type('form').send({
        grant_type: 'client_credentials',
        client_id: client.id,
        client_secret: client.secret,
        scope: 'system/Observation.rs',
      });
      expect(res).toHaveStatus(200);
      expect(res.body.scope).toBe('system/Observation.rs');
    });

    test.each(['system/Patient.rs', 'openid', undefined])('Scope %s refused', async (scope) => {
      const { client } = await createTestProject({
        withClient: true,
        client: { allowedScope: ['system/Observation.rs'] },
      });
      const res = await request(app)
        .post('/oauth2/token')
        .type('form')
        .send({
          grant_type: 'client_credentials',
          client_id: client.id,
          client_secret: client.secret,
          ...(scope ? { scope } : {}),
        });
      expect(res).toHaveStatus(400);
      expect(res.body.error).toBe('invalid_scope');
    });
  });
});
