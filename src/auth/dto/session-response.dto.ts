import { ApiProperty } from '@nestjs/swagger';

export class SessionResponseDto {
  @ApiProperty({
    format: 'uuid',
    example: 'a728eb5c-5a21-4125-8af8-11fef946247d',
  })
  id!: string;

  @ApiProperty({
    enum: ['password', 'otp', 'github', 'microsoft', 'google'],
    example: 'password',
  })
  authMethod!: string;

  @ApiProperty({
    type: String,
    nullable: true,
    example: 'Chrome 131 on Windows 10/11',
  })
  deviceName!: string | null;

  @ApiProperty({ type: String, nullable: true, example: '127.0.0.1' })
  ipAddress!: string | null;

  @ApiProperty({ example: 'Windows 10/11' })
  operatingSystem!: string;

  @ApiProperty({ example: 'Chrome 131' })
  browser!: string;

  @ApiProperty({ format: 'date-time', example: '2026-12-29T11:58:00.000Z' })
  createdAt!: string;

  @ApiProperty({ format: 'date-time', example: '2026-12-29T12:00:00.000Z' })
  lastSeenAt!: string;

  @ApiProperty({ format: 'date-time', example: '2027-01-28T11:58:00.000Z' })
  expiresAt!: string;
}
