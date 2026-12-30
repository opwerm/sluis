import { join } from 'node:path';
import { Fake } from './server.ts';

// `just console-dev`: the built pages with the fake server behind them. The sign-in page offers the cases.

const fake = new Fake({ dist: join(import.meta.dirname, '../dist') });
const address = await fake.listen(Number(process.env.PORT ?? 24680));
console.log(`The console with made-up people: ${address}`);
