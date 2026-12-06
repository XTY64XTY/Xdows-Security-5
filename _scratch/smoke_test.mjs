import * as m from './demo_collections.js';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('./demo_collections.js', import.meta.url), 'utf8');

console.log('文件字符数:', src.length);
console.log('代码行数:', src.split('\n').length);
console.log('导出数量:', Object.keys(m).length);
console.log('导出列表:', Object.keys(m).join(', '));
console.log('chunk:', JSON.stringify(m.chunk([1, 2, 3, 4, 5], 2)));
console.log('unique:', JSON.stringify(m.unique([1, 1, 2, 3, 3])));
console.log('camelCase:', m.camelCase('Hello World 你好'));
console.log('bytesToReadable(-1536):', m.bytesToReadable(-1536));
console.log('truncate:', m.truncate('abcdefghij', 5));
console.log('formatDate:', m.formatDate(new Date(2024, 0, 2, 3, 4, 5)));
console.log('retry:', await m.retry(async () => 42));
const run = m.createLimit(2);
const results = await Promise.all([1, 2, 3, 4].map((n) => run(() => m.sleep(20).then(() => n))));
console.log('createLimit:', JSON.stringify(results));