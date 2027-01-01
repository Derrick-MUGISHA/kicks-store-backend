import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Transform } from 'class-transformer';
import {
  IsEmail,
  Equals,
  Matches,
  ValidateIf,
  IsOptional,
  IsString,
  MaxLength,
  MinLength,
} from 'class-validator';

export class RegisterDto {
  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @Matches(/\S/)
  @MaxLength(100)
  name?: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(24)
  phone?: string;

  @ApiPropertyOptional()
  @ValidateIf(
    (o: RegisterDto) =>
      o.name !== undefined ||
      o.phone !== undefined ||
      o.privacyAccepted !== undefined,
  )
  @Equals(true)
  privacyAccepted?: boolean;

  @ApiProperty({
    description:
      'Email address used to sign in and receive verification codes.',
    example: 'customer@example.com',
    maxLength: 254,
  })
  @Transform(({ value }) =>
    typeof value === 'string' ? value.trim().toLowerCase() : value,
  )
  @IsEmail()
  @MaxLength(254)
  email!: string;

  @ApiPropertyOptional({
    description:
      'Optional account password, between 8 and 128 characters. Omit for passwordless OTP-only registration.',
    example: 'CorrectHorseBatteryStaple!',
    format: 'password',
    minLength: 8,
    maxLength: 128,
  })
  @IsOptional()
  @IsString()
  @MinLength(8)
  @MaxLength(128)
  password?: string;

  @ApiPropertyOptional({
    description:
      'IANA timezone from the browser, for example Intl.DateTimeFormat().resolvedOptions().timeZone. Defaults to UTC.',
    example: 'Africa/Kigali',
    maxLength: 100,
  })
  @Transform(({ value }) => (typeof value === 'string' ? value.trim() : value))
  @IsOptional()
  @IsString()
  @MaxLength(100)
  timezone?: string;
}
