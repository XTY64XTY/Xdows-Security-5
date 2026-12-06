/**
 * demo_collections.js
 * 随便写的一个小工具集：数组/对象/字符串/数字/日期/简单缓存/事件总线。
 * 纯 ESM，零依赖，Node 与浏览器通用。
 *
 * 约定：
 *   - 所有导出函数不修改入参（缓存/发射器这类有状态对象除外）。
 *   - 参数非法时抛 TypeError / RangeError，不静默返回垃圾值。
 *
 * @version 0.2.0
 * @license MIT
 */

// ---------------------------------------------------------------- 1. 数组

export function chunk(list, size) {
  if (!Array.isArray(list)) throw new TypeError('chunk: first arg must be an array');
  if (!Number.isInteger(size) || size <= 0) throw new RangeError('chunk: size must be a positive integer');
  const out = [];
  for (let i = 0; i < list.length; i += size) out.push(list.slice(i, i + size));
  return out;
}

/**
 * 去重，保留首次出现的元素及其顺序。
 * @param {Array} list 源数组
 * @param {(item: any) => any} [keyFn] 自定义去重键，默认用元素本身
 * @returns {Array} 新数组
 */
export function unique(list, keyFn) {
  const seen = new Set();
  const out = [];
  const pickKey = typeof keyFn === 'function' ? keyFn : (item) => item;
  for (const item of list) {
    const key = pickKey(item);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}

export function groupBy(list, keyFn) {
  const map = new Map();
  for (const item of list) {
    const key = typeof keyFn === 'function' ? keyFn(item) : item[keyFn];
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(item);
  }
  return map;
}

export function sortBy(list, keyFn, direction = 'asc') {
  const sign = direction === 'desc' ? -1 : 1;
  const copy = list.slice();
  copy.sort((a, b) => {
    const ka = typeof keyFn === 'function' ? keyFn(a) : a[keyFn];
    const kb = typeof keyFn === 'function' ? keyFn(b) : b[keyFn];
    if (ka === kb) return 0;
    if (ka === null || ka === undefined) return 1;
    if (kb === null || kb === undefined) return -1;
    return ka > kb ? sign : -sign;
  });
  return copy;
}

export function flattenDeep(value, depth = Infinity) {
  const out = [];
  const walk = (node, level) => {
    if (Array.isArray(node) && level > 0) {
      for (const child of node) walk(child, level - 1);
    } else {
      out.push(node);
    }
  };
  walk(value, depth);
  return out;
}

export function sumBy(list, pickFn) {
  return list.reduce((acc, item) => acc + Number(pickFn(item) || 0), 0);
}

export function shuffle(list, random = Math.random) {
  const copy = list.slice();
  for (let i = copy.length - 1; i > 0; i -= 1) {
    const j = Math.floor(random() * (i + 1));
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

// ---------------------------------------------------------------- 2. 对象

export function pick(source, keys) {
  const out = {};
  for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(source, key)) out[key] = source[key];
  }
  return out;
}

export function omit(source, keys) {
  const banned = new Set(keys);
  const out = {};
  for (const [key, value] of Object.entries(source)) {
    if (!banned.has(key)) out[key] = value;
  }
  return out;
}

export function deepMerge(target, patch) {
  const out = { ...target };
  for (const [key, value] of Object.entries(patch)) {
    const current = out[key];
    if (isPlainObject(current) && isPlainObject(value)) {
      out[key] = deepMerge(current, value);
    } else if (Array.isArray(current) && Array.isArray(value)) {
      out[key] = current.concat(value);
    } else {
      out[key] = value;
    }
  }
  return out;
}

export function isPlainObject(value) {
  return Object.prototype.toString.call(value) === '[object Object]';
}

export function getPath(source, path, fallback) {
  const parts = Array.isArray(path) ? path : String(path).split('.').filter(Boolean);
  let cursor = source;
  for (const part of parts) {
    if (cursor === null || cursor === undefined) return fallback;
    cursor = cursor[part];
  }
  return cursor === undefined ? fallback : cursor;
}

export function setPath(target, path, value) {
  const parts = Array.isArray(path) ? path : String(path).split('.').filter(Boolean);
  if (parts.length === 0) return target;
  let cursor = target;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const part = parts[i];
    if (!isPlainObject(cursor[part]) && !Array.isArray(cursor[part])) cursor[part] = {};
    cursor = cursor[part];
  }
  cursor[parts[parts.length - 1]] = value;
  return target;
}

export function invert(map) {
  const out = {};
  for (const [key, value] of Object.entries(map)) out[String(value)] = key;
  return out;
}

// ---------------------------------------------------------------- 3. 字符串

export function slugify(text) {
  return String(text)
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9\u4e00-\u9fa5]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

export function camelCase(text) {
  return slugify(text)
    .split('-')
    .filter(Boolean)
    .map((word, index) => (index === 0 ? word : word.charAt(0).toUpperCase() + word.slice(1)))
    .join('');
}

export function truncate(text, maxLength, suffix = '…') {
  const value = String(text);
  if (!Number.isFinite(maxLength) || maxLength <= 0) return '';
  if (value.length <= maxLength) return value;
  return value.slice(0, Math.max(0, maxLength - suffix.length)) + suffix;
}

export function escapeHtml(text) {
  const table = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  return String(text).replace(/[&<>"']/g, (ch) => table[ch]);
}

export function template(text, data) {
  return String(text).replace(/\{\{\s*([\w.]+)\s*\}\}/g, (match, key) => {
    const value = getPath(data, key, '');
    return value === null || value === undefined ? '' : String(value);
  });
}

export function bytesToReadable(bytes) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const sign = Number(bytes) < 0 ? -1 : 1;
  let value = Math.abs(Number(bytes) || 0);
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${sign < 0 ? '-' : ''}${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

// ---------------------------------------------------------------- 4. 数字与随机

export function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

export function roundTo(value, digits = 2) {
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}

export function range(start, end, step = 1) {
  const out = [];
  if (step === 0) throw new RangeError('range: step must not be zero');
  if (start <= end) {
    for (let i = start; i < end; i += step) out.push(i);
  } else {
    for (let i = start; i > end; i += step) out.push(i);
  }
  return out;
}

export function createRandom(seed = Date.now()) {
  let state = seed >>> 0 || 1;
  return function next() {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    state >>>= 0;
    return state / 0xffffffff;
  };
}

export function randomId(prefix = 'id') {
  const stamp = Date.now().toString(36);
  const noise = Math.random().toString(36).slice(2, 8);
  return `${prefix}_${stamp}${noise}`;
}

// ---------------------------------------------------------------- 5. 日期

export function formatDuration(ms) {
  const total = Math.max(0, Math.floor(ms / 1000));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  const pad = (n) => String(n).padStart(2, '0');
  return hours > 0 ? `${hours}:${pad(minutes)}:${pad(seconds)}` : `${pad(minutes)}:${pad(seconds)}`;
}

export function formatDate(input, pattern = 'YYYY-MM-DD HH:mm:ss') {
  const date = input instanceof Date ? input : new Date(input);
  const pad = (n) => String(n).padStart(2, '0');
  const parts = {
    YYYY: String(date.getFullYear()),
    MM: pad(date.getMonth() + 1),
    DD: pad(date.getDate()),
    HH: pad(date.getHours()),
    mm: pad(date.getMinutes()),
    ss: pad(date.getSeconds()),
  };
  return pattern.replace(/YYYY|MM|DD|HH|mm|ss/g, (token) => parts[token]);
}

export function debounce(fn, wait = 200) {
  let timer = null;
  function debounced(...args) {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = null;
      fn.apply(this, args);
    }, wait);
  }
  debounced.cancel = () => {
    if (timer) clearTimeout(timer);
    timer = null;
  };
  return debounced;
}

export function throttle(fn, wait = 200) {
  let last = 0;
  return function throttled(...args) {
    const now = Date.now();
    if (now - last < wait) return undefined;
    last = now;
    return fn.apply(this, args);
  };
}

// ---------------------------------------------------------------- 6. 缓存

export function createCache({ ttl = 60_000, limit = 500 } = {}) {
  const store = new Map();

  function isStale(entry) {
    return entry.expireAt !== 0 && entry.expireAt <= Date.now();
  }

  function evictIfNeeded() {
    while (store.size > limit) {
      const oldestKey = store.keys().next().value;
      store.delete(oldestKey);
    }
  }

  return {
    get(key) {
      const entry = store.get(key);
      if (!entry) return undefined;
      if (isStale(entry)) {
        store.delete(key);
        return undefined;
      }
      // 让最近访问的键排到末尾，近似 LRU
      store.delete(key);
      store.set(key, entry);
      return entry.value;
    },
    set(key, value, customTtl) {
      const life = customTtl === undefined ? ttl : customTtl;
      store.set(key, { value, expireAt: life > 0 ? Date.now() + life : 0 });
      evictIfNeeded();
      return value;
    },
    async remember(key, producer) {
      const hit = this.get(key);
      if (hit !== undefined) return hit;
      const value = await producer();
      this.set(key, value);
      return value;
    },
    delete(key) {
      return store.delete(key);
    },
    clear() {
      store.clear();
    },
    get size() {
      return store.size;
    },
  };
}

// ---------------------------------------------------------------- 7. 简易事件总线

export function createEmitter() {
  const listeners = new Map();

  return {
    on(event, handler) {
      if (!listeners.has(event)) listeners.set(event, new Set());
      listeners.get(event).add(handler);
      return () => this.off(event, handler);
    },
    off(event, handler) {
      const bucket = listeners.get(event);
      if (!bucket) return false;
      const removed = bucket.delete(handler);
      if (bucket.size === 0) listeners.delete(event);
      return removed;
    },
    emit(event, payload) {
      const bucket = listeners.get(event);
      if (!bucket) return 0;
      for (const handler of Array.from(bucket)) {
        try {
          handler(payload);
        } catch (error) {
          console.error(`[emitter] handler for "${event}" threw:`, error);
        }
      }
      return bucket.size;
    },
    once(event, handler) {
      const wrapper = (payload) => {
        this.off(event, wrapper);
        handler(payload);
      };
      return this.on(event, wrapper);
    },
    listenerCount(event) {
      return listeners.get(event)?.size ?? 0;
    },
  };
}// ---------------------------------------------------------------- 8. 异步小工具（本次修改新增）

/** 毫秒级等待，配合 async/await 使用。 */
export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));
}

/**
 * 失败重试：指数退避，最多 attempts 次。
 * @param {() => Promise<any>} task 要执行的任务
 * @param {{attempts?: number, delay?: number, factor?: number, onRetry?: Function}} [options]
 */
export async function retry(task, { attempts = 3, delay = 200, factor = 2, onRetry } = {}) {
  let lastError;
  let wait = delay;
  for (let i = 1; i <= attempts; i += 1) {
    try {
      return await task(i);
    } catch (error) {
      lastError = error;
      if (i === attempts) break;
      if (typeof onRetry === 'function') onRetry(error, i);
      await sleep(wait);
      wait *= factor;
    }
  }
  throw lastError;
}

/** 并发上限控制：同时最多 limit 个任务在跑。 */
export function createLimit(limit = 4) {
  let running = 0;
  const queue = [];

  const next = () => {
    if (running >= limit || queue.length === 0) return;
    running += 1;
    const { task, resolve, reject } = queue.shift();
    Promise.resolve()
      .then(task)
      .then(resolve, reject)
      .finally(() => {
        running -= 1;
        next();
      });
  };

  return function run(task) {
    return new Promise((resolve, reject) => {
      queue.push({ task, resolve, reject });
      next();
    });
  };
}