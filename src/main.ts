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
  const app = await NestFactory.create(AppModule, {
    instrument: ObserveInstrument,
  });
  app.enableShutdownHooks();
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
    }),
  );

  const swaggerConfig = new DocumentBuilder()
    .setTitle('Kicks Store API')
    .setDescription('API documentation for the Kicks Store backend.')
    .setVersion('0.0.1')
    .addBearerAuth()
    .build();
  const document = SwaggerModule.createDocument(app, swaggerConfig);
  SwaggerModule.setup('docs', app, document, {
    swaggerOptions: { persistAuthorization: false },
  });

  await app.listen(process.env.PORT ?? 3000);
}
await bootstrap();
