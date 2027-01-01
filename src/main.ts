import { isIP } from 'node:net';
import type { NestExpressApplication } from '@nestjs/platform-express';
import 'dotenv/config';
import { ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { AppModule, ObserveInstrument } from './app.module.js';

async function bootstrap() {
  const { JWT_SECRET, OTP_HASH_SECRET } = process.env;
  if (
    !JWT_SECRET ||
    !OTP_HASH_SECRET ||
    JWT_SECRET === OTP_HASH_SECRET ||
    [JWT_SECRET, OTP_HASH_SECRET].some(
      (value) => value.trim().length < 32 || value.startsWith('replace_with_'),
    )
  ) {
    throw new Error(
      'Configure separate JWT_SECRET and OTP_HASH_SECRET values of at least 32 characters each.',
    );
  }
  const app = await NestFactory.create<NestExpressApplication>(AppModule, {
    instrument: ObserveInstrument,
  });
  const proxies =
    process.env.TRUSTED_PROXY_IPS?.split(',')
      .map((ip) => ip.trim())
      .filter(Boolean) ?? [];
  if (proxies.some((ip) => !isIP(ip)))
    throw new Error('Expected IP addresses in TRUSTED_PROXY_IPS');
  if (proxies.length) app.set('trust proxy', proxies);
  app.enableShutdownHooks();
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
    }),
  );

  const swaggerConfig = new DocumentBuilder()
    .setTitle('Kick’s shoe archive API')
    .setDescription(
      'Catalog, reader accounts and publishing. Browser requests use same-origin cookies and X-Kicks-Client set to web.',
    )
    .setVersion('0.0.1')
    .addBearerAuth()
    .addCookieAuth('kicks_access')
    .build();
  const document = SwaggerModule.createDocument(app, swaggerConfig);
  SwaggerModule.setup('docs', app, document, {
    swaggerOptions: { persistAuthorization: false },
  });

  await app.listen(process.env.PORT ?? 3000);
}
await bootstrap();
