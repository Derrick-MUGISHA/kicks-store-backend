import { ApiProperty } from '@nestjs/swagger';

export class UserProfileDto {
  @ApiProperty({
    format: 'uuid',
    example: '6a3f50aa-edb4-45d7-b272-d74f84272bc1',
  })
  id!: string;

  @ApiProperty({ example: 'customer@example.com' })
  email!: string;

  @ApiProperty({
    type: String,
    format: 'date-time',
    nullable: true,
    example: '2026-12-29T12:00:00.000Z',
  })
  emailVerifiedAt!: string | null;

  @ApiProperty({ example: 'Africa/Kigali' })
  timezone!: string;

  @ApiProperty({ example: 'Windows 10/11' })
  operatingSystem!: string;

  @ApiProperty({ example: 'Chrome 131' })
  browser!: string;

  @ApiProperty({
    enum: ['password', 'otp', 'github', 'microsoft', 'google'],
    example: 'password',
  })
  registrationMethod!: string;

  @ApiProperty({
    enum: ['email', 'github', 'microsoft', 'google'],
    example: 'email',
  })
  registrationProvider!: string;

  @ApiProperty({ format: 'date-time', example: '2026-12-29T11:58:00.000Z' })
  createdAt!: string;
}
