import { SwaggerModule, DocumentBuilder } from '@nestjs/swagger';
import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication } from '@nestjs/common';
import request from 'supertest';
import { App } from 'supertest/types.js';
import { AppModule } from './../src/app.module.js';

describe('API routes (e2e)', () => {
  let app: INestApplication<App>;

  beforeEach(async () => {
    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleFixture.createNestApplication();
    await app.init();
  });

  it('does not expose the starter greeting', () => {
    return request(app.getHttpServer()).get('/').expect(404);
  });

  it('describes reader, catalog and editorial requests in OpenAPI', () => {
    const doc = SwaggerModule.createDocument(
      app,
      new DocumentBuilder().setTitle('Archive').setVersion('1').build(),
    );
    const paths = doc.paths;
    expect(paths['/auth/browser/products']?.get?.parameters).toHaveLength(6);
    expect(
      paths['/auth/browser/editor/products/{id}']?.put?.requestBody,
    ).toBeDefined();
    expect(
      paths['/auth/browser/history/{id}/{language}']?.get?.summary,
    ).toContain('Reader');
    expect(paths['/auth/browser/sessions/{id}']?.delete).toBeDefined();
    expect(
      paths['/auth/browser/products/{id}/views']?.post?.responses,
    ).toHaveProperty('200');
    expect(paths['/auth/browser/login']?.post?.responses).toHaveProperty('202');
  });
  afterEach(async () => {
    await app.close();
  });
});
