import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Type } from 'class-transformer';
import {
  IsString,
  IsBoolean,
  IsUUID,
  IsUrl,
  IsIn,
  Matches,
  MaxLength,
  IsOptional,
  IsInt,
  Min,
  Max,
  IsDefined,
  IsObject,
  ValidateNested,
} from 'class-validator';
export class ViewDto {
  @ApiProperty({ format: 'uuid' }) @IsUUID('4') eventId!: string;
  @ApiProperty({ enum: ['en', 'fr', 'rw'] })
  @IsIn(['en', 'fr', 'rw'])
  language!: string;
}
export class BrowseDto {
  @ApiPropertyOptional() @IsOptional() @IsString() @MaxLength(100) q?: string;
  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(80)
  brand?: string;
  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(40)
  category?: string;
  @ApiPropertyOptional()
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit = 50;
  @ApiPropertyOptional()
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(1000000)
  offset = 0;
}
export class EditionDto {
  @ApiProperty() @IsString() @Matches(/\S/) @MaxLength(160) title!: string;
  @ApiProperty() @IsString() @Matches(/\S/) @MaxLength(160) edition!: string;
  @ApiProperty()
  @IsString()
  @MaxLength(12000)
  @Matches(/\S+(?:\s+\S+){3}/)
  history!: string;
  @ApiProperty() @IsString() @MaxLength(240) detail!: string;
  @ApiProperty() @IsString() @MaxLength(160) phrase!: string;
  @ApiProperty() @IsString() @MaxLength(160) material!: string;
  @ApiProperty() @IsString() @MaxLength(160) signature!: string;
}
class Languages {
  @ApiProperty()
  @IsDefined()
  @IsObject()
  @ValidateNested()
  @Type(() => EditionDto)
  en!: EditionDto;
  @ApiPropertyOptional()
  @IsOptional()
  @IsObject()
  @ValidateNested()
  @Type(() => EditionDto)
  fr?: EditionDto;
  @ApiPropertyOptional()
  @IsOptional()
  @IsObject()
  @ValidateNested()
  @Type(() => EditionDto)
  rw?: EditionDto;
}
export class ShoeDto {
  @ApiProperty() @IsInt() @Min(0) revision!: number;
  @ApiProperty() @IsBoolean() published!: boolean;
  @ApiProperty() @IsString() @Matches(/\S/) @MaxLength(80) name!: string;
  @ApiProperty() @IsString() @Matches(/\S/) @MaxLength(100) model!: string;
  @ApiProperty() @Matches(/^(?:\d{4}|Unknown)$/) year!: string;
  @ApiProperty() @IsString() @Matches(/\S/) @MaxLength(100) designer!: string;
  @ApiProperty() @IsString() @Matches(/\S/) @MaxLength(40) category!: string;
  @ApiProperty() @Matches(/^#[0-9a-f]{6}$/i) color!: string;
  @ApiProperty()
  @Matches(/^\/images\/[a-z0-9_-]+\.(?:png|webp|jpg)$/i)
  @MaxLength(180)
  image!: string;
  @ApiProperty()
  @IsUrl({ protocols: ['https'], require_protocol: true, disallow_auth: true })
  @MaxLength(1024)
  source!: string;
  @ApiProperty()
  @IsDefined()
  @IsObject()
  @ValidateNested()
  @Type(() => Languages)
  copy!: Languages;
}

// The public projection is independent of the editable record and never includes full text.
export class ProductCardDto {
  @ApiProperty() id!: string;
  @ApiProperty() name!: string;
  @ApiProperty() model!: string;
  @ApiProperty() label!: string;
  @ApiProperty() year!: string;
  @ApiProperty() category!: string;
  @ApiProperty() designer!: string;
  @ApiProperty() image!: string;
  @ApiProperty() source!: string;
  @ApiProperty() color!: string;
  @ApiProperty() tint!: string;
  @ApiProperty() heading!: string;
  @ApiProperty() line!: string;
  @ApiProperty() displayNumber!: string;
  @ApiProperty({
    description:
      'Localized public excerpts. Only the first half of the history is included.',
  })
  copy!: Languages;
}
export class ProductPageDto {
  @ApiProperty() total!: number;
  @ApiProperty({ type: [ProductCardDto] }) products!: ProductCardDto[];
}
export class VisitResultDto {
  @ApiProperty() product!: ProductCardDto;
  @ApiProperty({ description: 'False if this event ID was already recorded.' })
  recorded!: boolean;
}
export class RevisionDto {
  @ApiProperty() id!: string;
  @ApiProperty() revision!: number;
}
export class StatsDto extends RevisionDto {
  @ApiProperty() label!: string;
  @ApiProperty() published!: boolean;
  @ApiProperty() views!: number;
  @ApiProperty() reads!: number;
  @ApiProperty() lastDayViews!: number;
}
