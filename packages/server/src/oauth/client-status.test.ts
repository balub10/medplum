// SPDX-FileCopyrightText: Copyright Orangebot, Inc. and Medplum contributors
// SPDX-License-Identifier: Apache-2.0
import type { WithId } from '@medplum/core';
import type { ClientApplication, Project } from '@medplum/fhirtypes';
import express from 'express';
import { randomUUID } from 'node:crypto';
import { URLSearchParams } from 'node:url';
import request from 'supertest';
import { inviteUser } from '../admin/invite';
import { initApp, shutdownApp } from '../app';
import { loadTestConfig } from '../config/loader';
import { getGlobalSystemRepo } from '../fhir/repo';
import { createTestProject, withTestContext } from '../test.setup';

describe('Switched-off ClientApplication', () => {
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

  async function createClient(status?: ClientApplication['status']): Promise<WithId<ClientApplication>> {
    return withTestContext(() =>
      getGlobalSystemRepo().createResource<ClientApplication>({
        resourceType: 'ClientApplication',
        meta: { project: project.id },
        name: 'SMART App',
        redirectUris: ['https://example.com/'],
        status,
      })
    );
  }

  async function setStatus(client: WithId<ClientApplication>, status: ClientApplication['status']): Promise<void> {
    const systemRepo = getGlobalSystemRepo();
    await withTestContext(async () => {
      const current = await systemRepo.readResource<ClientApplication>('ClientApplication', client.id);
      await systemRepo.updateResource<ClientApplication>({ ...current, status });
    });
  }

  function authorize(client: ClientApplication): request.Test {
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: client.id as string,
      redirect_uri: 'https://example.com/',
      scope: 'openid offline_access',
      code_challenge: 'xyz',
      code_challenge_method: 'plain',
    });
    return request(app).get('/oauth2/authorize?' + params.toString());
  }

  function signIn(client: ClientApplication): request.Test {
    return request(app).post('/auth/login').type('json').send({
      email,
      password,
      clientId: client.id,
      scope: 'openid offline_access',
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

  async function getRefreshToken(client: ClientApplication): Promise<string> {
    const res = await signIn(client);
    expect(res).toHaveStatus(200);
    const res2 = await exchangeCode(res.body.code);
    expect(res2).toHaveStatus(200);
    expect(res2.body.refresh_token).toBeDefined();
    return res2.body.refresh_token;
  }

  describe.each([undefined, 'active'] as const)('status %s is unchanged', (status) => {
    test('Authorize starts a login', async () => {
      const client = await createClient(status);
      const res = await authorize(client);
      expect(res).toHaveStatus(302);
    });

    test('Sign in, code exchange and refresh succeed', async () => {
      const client = await createClient(status);
      const refreshToken = await getRefreshToken(client);
      const res = await refresh(refreshToken);
      expect(res).toHaveStatus(200);
      expect(res.body.access_token).toBeDefined();
    });
  });

  describe.each(['off', 'error'] as const)('status %s', (status) => {
    test('Authorize starts no login', async () => {
      const client = await createClient(status);
      const res = await authorize(client);
      expect(res).toHaveStatus(400);
      expect(res.text).toBe('Invalid client');
    });

    test('Sign in refused', async () => {
      const client = await createClient(status);
      const res = await signIn(client);
      expect(res).toHaveStatus(400);
      expect(res.body.issue?.[0]?.details?.text).toBe('Invalid client');
    });

    test('Code exchange refused when the client is switched off after sign in', async () => {
      const client = await createClient('active');
      const res = await signIn(client);
      expect(res).toHaveStatus(200);

      await setStatus(client, status);
      const res2 = await exchangeCode(res.body.code);
      expect(res2).toHaveStatus(400);
      expect(res2.body.error).toBe('invalid_request');
      expect(res2.body.error_description).toBe('Invalid client');
      expect(res2.body.access_token).toBeUndefined();
    });

    test('Refresh refused, without consuming the refresh token', async () => {
      const client = await createClient('active');
      const refreshToken = await getRefreshToken(client);

      await setStatus(client, status);
      const res = await refresh(refreshToken);
      expect(res).toHaveStatus(400);
      expect(res.body.error).toBe('invalid_request');
      expect(res.body.error_description).toBe('Invalid client');
      expect(res.body.access_token).toBeUndefined();

      // The refused refresh did not rotate the secret, so switching the client back on restores it
      await setStatus(client, 'active');
      const res2 = await refresh(refreshToken);
      expect(res2).toHaveStatus(200);
      expect(res2.body.access_token).toBeDefined();
    });
  });
});
