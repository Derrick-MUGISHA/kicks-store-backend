import {
  Body,
  Controller,
  Get,
  Put,
  Delete,
  Post,
  Query,
  Req,
  Param,
  HttpCode,
  UseGuards,
  ForbiddenException,
} from '@nestjs/common';
import {
  ApiTags,
  ApiOkResponse,
  ApiConflictResponse,
  ApiCookieAuth,
  ApiHeader,
  ApiOperation,
} from '@nestjs/swagger';
import type { Request } from 'express';
import { BrowserIdentity } from '../auth/browser-identity.js';
import { AuthRateGuard } from '../auth/auth-rate.guard.js';
import { ArchiveService } from './archive.service.js';
import {
  BrowseDto,
  ShoeDto,
  ViewDto,
  ProductCardDto,
  ProductPageDto,
  VisitResultDto,
  StatsDto,
  RevisionDto,
} from './archive.dto.js';

@ApiTags('Shoe archive')
@ApiHeader({
  name: 'X-Kicks-Client',
  example: 'web',
  description: 'Required for writes, accounts and full histories.',
})
@Controller('auth/browser')
@UseGuards(AuthRateGuard)
export class ArchiveController {
  constructor(
    private archive: ArchiveService,
    private identity: BrowserIdentity,
  ) {}
  @Get('products')
  @ApiOkResponse({ type: ProductPageDto })
  @ApiOperation({ summary: 'Search published shoes and translated previews' })
  products(@Query() filters: BrowseDto) {
    return this.archive.list(filters);
  }
  @Get('products/:id')
  @ApiOkResponse({ type: ProductCardDto })
  @ApiOperation({ summary: 'Fetch a public shoe without counting a visit' })
  product(@Param('id') id: string) {
    return this.archive.product(id);
  }
  @Post('products/:id/views')
  @ApiOkResponse({ type: VisitResultDto })
  @HttpCode(200)
  @ApiOperation({
    summary:
      'Record one detail visit and return the current shoe. Retry using the same event UUID.',
  })
  view(@Param('id') id: string, @Body() event: ViewDto, @Req() req: Request) {
    if (req.get('X-Kicks-Client') !== 'web') throw new ForbiddenException();
    return this.archive.view(id, event);
  }
  @ApiCookieAuth()
  @Get('history/:id/:language')
  @ApiOkResponse({
    schema: { type: 'object', properties: { history: { type: 'string' } } },
  })
  @ApiOperation({
    summary:
      'Reader only. Record a full read and return the history in en, fr or rw.',
  })
  async history(
    @Param('id') id: string,
    @Param('language') lang: string,
    @Req() req: Request,
  ) {
    await this.identity.current(req);
    return this.archive.history(id, lang);
  }
  @ApiCookieAuth()
  @Get('saved')
  @ApiOkResponse({ type: [String] })
  @ApiOperation({ summary: 'List my saved shoe IDs, most recent first' })
  async saved(@Req() req: Request) {
    return this.archive.saves((await this.identity.current(req)).sub);
  }
  @ApiCookieAuth()
  @Put('saved/:id')
  @HttpCode(204)
  @ApiOperation({ summary: 'Save a published shoe to my account' })
  async save(@Req() req: Request, @Param('id') id: string) {
    await this.archive.save((await this.identity.current(req)).sub, id);
  }
  @ApiCookieAuth()
  @Delete('saved/:id')
  @HttpCode(204)
  @ApiOperation({ summary: 'Remove a shoe from my saved list' })
  async remove(@Req() req: Request, @Param('id') id: string) {
    await this.archive.remove((await this.identity.current(req)).sub, id);
  }
  @ApiCookieAuth()
  @Get('editor/stats')
  @ApiOkResponse({ type: [StatsDto] })
  @ApiOperation({
    summary:
      'Editor only. Published and draft shoes with lifetime views, reads and 24-hour views',
  })
  async stats(@Req() req: Request) {
    await this.identity.editor(req);
    return this.archive.stats();
  }
  @ApiCookieAuth()
  @Get('editor/products/:id')
  @ApiOkResponse({ type: ShoeDto })
  @ApiOperation({
    summary: 'Editor only. Load the full editable record and revision',
  })
  async edit(@Req() req: Request, @Param('id') id: string) {
    await this.identity.editor(req);
    return this.archive.edit(id);
  }
  @ApiCookieAuth()
  @Put('editor/products/:id')
  @ApiOkResponse({ type: RevisionDto })
  @ApiConflictResponse({ description: 'Stale revision or duplicate ID' })
  @ApiOperation({
    summary:
      'Editor only. Create with revision 0, update or unpublish with current revision',
  })
  async put(
    @Req() req: Request,
    @Param('id') id: string,
    @Body() input: ShoeDto,
  ) {
    return this.archive.put(id, input, await this.identity.editor(req));
  }
}
