// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// House style for the application code, checked without any package: spacing
// around keywords, braces, commas, colons and operators, one statement per line.
// String, template, regular expression and comment contents are ignored, so only
// the code itself is checked. Run directly for a full report:
//   node test/style.test.js

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FOLDERS = ['src', 'engines', 'scripts', 'demo', 'test'];
const SKIP = /[\\/]i18n[\\/](?!index\.js)/; // translation dictionaries are data

const RULES = [
  [/(?<![.\w$])(?:if|for|while|switch|catch)\(/, 'space after the keyword'],
  [/\)\{/, 'space between ) and {'],
  [/\}else|else\{/, 'spaces around else'],
  [/\S=>|=>(?=\S)/, 'spaces around =>'],
  [/,(?=\S)/, 'space after a comma'],
  [/;(?=[^\s;)])/, 'one statement per line'],
  [/\{(?=[^\s}])|[^\s{$]\}/, 'spaces inside braces'],
  [/[\w)\]](?:===|!==|&&|\|\||\?\?)|(?:===|!==|&&|\|\||\?\?)(?=[\w(!'"`[])/, 'spaces around comparisons and logic'],
  [/[\w)\]]=(?=[\w(['"`{!-])/, 'spaces around ='],
  [/[\w)\]](?:<=|>=|<|>)(?=[\w(])/, 'spaces around < and >'],
  [/(?<=[\w)\]])(?<![\d.][eE])[+*%/-](?=[\w(])/, 'spaces around arithmetic'],
  [/[\w)\]]\?(?=[\w(!'"`[])/, 'spaces around ?'],
  [/[\w)\]]:(?=[\w('"`[{!-])/, 'space after :'],
];

const REGEX_AFTER = new Set(['', '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<', '>', '~', '^']);
const REGEX_WORDS = new Set(['return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete', 'void', 'throw', 'yield', 'await']);

/** The code of a module with every literal replaced by Q and every comment removed; line breaks are kept. */
export function codeOnly(src) {
  let out = '';
  let i = 0;
  let depth = 0;
  const templates = []; // brace depth at each open ${
  let last = ''; // last code character that is not white space
  let word = ''; // last identifier or keyword, for telling a regular expression from a division
  const literal = (end) => {
    // Copy only the line breaks of src[i..end) and emit one Q for the literal.
    out += 'Q' + src.slice(i, end).replace(/[^\n]/g, '');
    i = end;
    last = 'Q';
    word = '';
  };
  const skipQuoted = (q) => {
    let j = i + 1;
    while (j < src.length && src[j] !== q) j += src[j] === '\\' ? 2 : 1;
    literal(j + 1);
  };
  const template = () => {
    // From just after a backtick or a closing }, up to the next ${ or closing backtick.
    let j = i;
    while (j < src.length) {
      if (src[j] === '\\') j += 2;
      else if (src[j] === '`') {
        literal(j + 1);
        return;
      } else if (src[j] === '$' && src[j + 1] === '{') {
        literal(j + 2);
        templates.push(depth);
        last = '(';
        return;
      } else j++;
    }
    literal(src.length);
  };
  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1];
    if (ch === '/' && next === '/') {
      while (i < src.length && src[i] !== '\n') i++;
    } else if (ch === '/' && next === '*') {
      const end = src.indexOf('*/', i + 2);
      const stop = end === -1 ? src.length : end + 2;
      out += src.slice(i, stop).replace(/[^\n]/g, '');
      i = stop;
    } else if (ch === "'" || ch === '"') {
      skipQuoted(ch);
    } else if (ch === '`') {
      i++;
      template();
    } else if (ch === '/' && (REGEX_AFTER.has(last) || REGEX_WORDS.has(word))) {
      let j = i + 1;
      let inClass = false;
      while (j < src.length && (inClass || src[j] !== '/')) {
        if (src[j] === '\\') j++;
        else if (src[j] === '[') inClass = true;
        else if (src[j] === ']') inClass = false;
        j++;
      }
      j++;
      while (/[a-z]/.test(src[j] || '')) j++;
      literal(j);
    } else if (ch === '}' && templates.length && templates.at(-1) === depth) {
      templates.pop();
      i++;
      template();
    } else {
      if (ch === '{') depth++;
      if (ch === '}') depth--;
      if (/[\w$]/.test(ch)) {
        word = /[\w$]/.test(out.at(-1) || '') ? word + ch : ch;
        last = ch;
      } else if (!/\s/.test(ch)) {
        word = '';
        last = ch;
      }
      out += ch;
      i++;
    }
  }
  return out;
}

function* sources() {
  const walk = function* (dir) {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) yield* walk(path);
      else if (name.endsWith('.js') && !SKIP.test(path)) yield path;
    }
  };
  for (const name of readdirSync(ROOT)) if (name.endsWith('.js')) yield join(ROOT, name);
  for (const folder of FOLDERS) {
    try {
      if (statSync(join(ROOT, folder)).isDirectory()) yield* walk(join(ROOT, folder));
    } catch {
      /* folder not in this package */
    }
  }
}

/** Line numbers where a statement follows another on the same line inside a block (not in `for (;;)`). */
function statementRuns(code) {
  const lines = [];
  const open = [];
  let line = 1;
  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    if (ch === '\n') line++;
    else if (ch === '(' || ch === '[' || ch === '{') open.push(ch);
    else if (ch === ')' || ch === ']' || ch === '}') open.pop();
    else if (ch === ';' && (open.at(-1) ?? '{') === '{') {
      const rest = /^[ \t]*([^ \t])/.exec(code.slice(i + 1));
      if (rest && rest[1] !== '\n' && rest[1] !== '}') lines.push(line);
    }
  }
  return lines;
}

export function problems() {
  const found = [];
  for (const path of sources()) {
    const code = codeOnly(readFileSync(path, 'utf8'));
    const lines = code.split('\n');
    lines.forEach((line, index) => {
      for (const [rule, message] of RULES) {
        if (rule.test(line)) found.push(`${relative(ROOT, path)}:${index + 1} ${message}: ${line.trim().slice(0, 100)}`);
      }
    });
    for (const n of statementRuns(code)) found.push(`${relative(ROOT, path)}:${n} one statement per line: ${lines[n - 1].trim().slice(0, 100)}`);
  }
  return found;
}

test('application code follows one house style', () => {
  const found = problems();
  assert.deepEqual(found, [], `${found.length} style problems, first ones:\n${found.slice(0, 20).join('\n')}`);
});

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const found = problems();
  console.log(found.join('\n'));
  console.log(`${found.length} problems`);
}
