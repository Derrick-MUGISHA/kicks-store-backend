import 'dotenv/config';
import { Injectable, OnApplicationShutdown } from '@nestjs/common';
import { Pool } from 'pg';

@Injectable()
export class DatabaseService implements OnApplicationShutdown {
  readonly pool: Pool;

  constructor() {
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) throw new Error('DATABASE_URL is required');
    this.pool = new Pool({ connectionString });
    this.pool.on('error', (error) =>
      console.error('PostgreSQL pool error', error),
    );
  }

  onApplicationShutdown() {
    return this.pool.end();
  }
}
