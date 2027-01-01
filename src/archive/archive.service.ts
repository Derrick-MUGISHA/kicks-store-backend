import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { DatabaseService } from '../database.service.js';
import type { BrowseDto, ShoeDto, ViewDto } from './archive.dto.js';

@Injectable()
export class ArchiveService {
  constructor(private db: DatabaseService) {}
  async list(filters: BrowseDto) {
    const { rows } = await this.db.pool.query(
      `WITH matching AS (
 SELECT card,position FROM archive_shoes WHERE published
 AND ($1='' OR strpos(lower(concat_ws(' ',card->>'label',card->>'designer',card->>'year',card->>'category',card#>>'{copy,en,edition}')),lower($1))>0)
 AND ($2='' OR card->>'name'=$2) AND ($3='' OR card->>'category'=$3)
 ) SELECT (SELECT count(*)::int FROM matching) AS total,
 coalesce((SELECT jsonb_agg(card ORDER BY position) FROM (SELECT * FROM matching ORDER BY position LIMIT $4 OFFSET $5) page),'[]') AS products`,
      [
        filters.q?.trim() || '',
        filters.brand || '',
        filters.category || '',
        filters.limit,
        filters.offset,
      ],
    );
    return rows[0];
  }
  async product(id: string) {
    const { rows } = await this.db.pool.query(
      'SELECT card FROM archive_shoes WHERE id=$1 AND published',
      [id],
    );
    if (!rows.length) throw new NotFoundException();
    return rows[0].card;
  }
  async view(id: string, event: ViewDto) {
    const { rows } = await this.db.pool.query(
      `WITH item AS (SELECT id,card FROM archive_shoes WHERE published AND id=$1),
 recorded AS (INSERT INTO archive_events(event_id,shoe_id,kind,language)
 SELECT $2,id,'view',$3 FROM item ON CONFLICT DO NOTHING RETURNING event_id)
 SELECT card AS product, EXISTS(SELECT FROM recorded) AS recorded FROM item`,
      [id, event.eventId, event.language],
    );
    if (!rows.length) throw new NotFoundException();
    return rows[0];
  }
  async history(id: string, lang: string) {
    if (!['en', 'fr', 'rw'].includes(lang)) throw new NotFoundException();
    const { rows } = await this.db.pool.query(
      `WITH item AS (SELECT id,histories->>$2 AS history FROM archive_shoes WHERE published AND id=$1),
 recorded AS (INSERT INTO archive_events(shoe_id,kind,language) SELECT id,'read',$2 FROM item WHERE history IS NOT NULL)
 SELECT history FROM item WHERE history IS NOT NULL`,
      [id, lang],
    );
    if (!rows.length) throw new NotFoundException();
    return rows[0];
  }
  async saves(user: string) {
    return (
      await this.db.pool.query(
        'SELECT shoe_id AS id FROM reader_saves JOIN archive_shoes ON id=shoe_id WHERE user_id=$1 AND published ORDER BY saved_at DESC',
        [user],
      )
    ).rows.map((r) => r.id);
  }
  async save(user: string, id: string) {
    const result = await this.db.pool.query(
      `INSERT INTO reader_saves(user_id,shoe_id) SELECT $1,id FROM archive_shoes WHERE id=$2 AND published
 ON CONFLICT(user_id,shoe_id) DO UPDATE SET saved_at=reader_saves.saved_at`,
      [user, id],
    );
    if (!result.rowCount) throw new NotFoundException();
  }
  async remove(user: string, id: string) {
    await this.db.pool.query(
      'DELETE FROM reader_saves WHERE user_id=$1 AND shoe_id=$2',
      [user, id],
    );
  }
  async stats() {
    return (
      await this.db.pool
        .query(`SELECT s.id,s.card->>'label' AS label,s.published,s.revision,
 count(*) FILTER(WHERE kind='view')::int AS views,count(*) FILTER(WHERE kind='read')::int AS reads,
 count(*) FILTER(WHERE kind='view' AND occurred_at>=now()-interval '24 hours')::int AS "lastDayViews"
 FROM archive_shoes s LEFT JOIN archive_events e ON s.id=e.shoe_id GROUP BY s.id ORDER BY views DESC,s.id`)
    ).rows;
  }
  async edit(id: string) {
    const { rows } = await this.db.pool.query(
      'SELECT card,histories,published,revision FROM archive_shoes WHERE id=$1',
      [id],
    );
    if (!rows.length) throw new NotFoundException();
    const { card, histories, published, revision } = rows[0];
    const {
      name,
      model,
      year,
      designer,
      category,
      color,
      image,
      source,
      copy,
    } = card;
    for (const lang of ['en', 'rw', 'fr']) copy[lang].history = histories[lang];
    return {
      name,
      model,
      year,
      designer,
      category,
      color,
      image,
      source,
      copy,
      published,
      revision,
    };
  }
  async put(id: string, input: ShoeDto, editor: string) {
    if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(id) || id.length > 100)
      throw new BadRequestException('Invalid shoe ID');
    const { revision, published, copy, ...fields } = input;
    const histories: Record<string, string> = {};
    const previews: Record<string, object> = {};
    for (const lang of ['en', 'fr', 'rw'] as const) {
      const text = copy[lang] ?? copy.en;
      const words = text.history.trim().split(/\s+/);
      histories[lang] = text.history.trim();
      previews[lang] = {
        title: text.title,
        edition: text.edition,
        detail: text.detail,
        phrase: text.phrase,
        material: text.material,
        signature: text.signature,
        history: words.slice(0, Math.ceil(words.length / 2)).join(' ') + '…',
      };
    }
    const card = {
      ...fields,
      id,
      label: fields.name + ' ' + fields.model,
      heading: fields.name.toUpperCase(),
      line: fields.model.toUpperCase(),
      displayNumber: '',
      tint: 'transparent',
      copy: previews,
    };
    const params = [id, card, histories, published, editor];
    const result =
      revision === 0
        ? await this.db.pool.query(
            `INSERT INTO archive_shoes(id,card,histories,published,updated_by)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING revision`,
            params,
          )
        : await this.db.pool.query(
            `UPDATE archive_shoes SET card=(card || $2::jsonb) - 'history',histories=$3,published=$4,updated_by=$5,updated_at=now(),revision=revision+1
 WHERE id=$1 AND revision=$6 RETURNING revision`,
            [...params, revision],
          );
    if (!result.rowCount)
      throw new ConflictException(
        'Record exists or changed. Reload the latest revision.',
      );
    return { id, revision: result.rows[0].revision };
  }
}
