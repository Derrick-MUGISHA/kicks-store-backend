import { ApiProperty } from '@nestjs/swagger';

export class TokenResponseDto {
  @ApiProperty({
    description:
      'Signed access JWT. The optional profile claim is encrypted for X-Profile-Key.',
    example: 'header.access.signature',
  })
  accessToken!: string;

  @ApiProperty({
    description: 'Single-use refresh JWT. Replace both tokens after rotation.',
    example: 'header.refresh.signature',
  })
  refreshToken!: string;
}

export class LoginChallengeDto {
  @ApiProperty({ example: true })
  otpRequired!: true;
  @ApiProperty({ example: 'Enter the login code sent to your email.' })
  message!: string;
}
