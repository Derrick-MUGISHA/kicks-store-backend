import { ApiProperty } from '@nestjs/swagger';
import { IsString, MinLength } from 'class-validator';

export class RefreshTokenDto {
  @ApiProperty({
    example: 'replace-with-your-current-refresh-token',
    minLength: 32,
    description:
      'Refresh token returned by login, OTP login, OAuth or refresh.',
  })
  @IsString()
  @MinLength(32)
  refreshToken!: string;
}
