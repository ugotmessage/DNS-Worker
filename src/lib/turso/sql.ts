/**
 * @file sql.ts
 * @description SQL script splitting and parsing utilities.
 */

/**
 * Splits a SQL script containing multiple semicolon-delimited statements safely,
 * correctly ignoring semicolons inside strings and comments.
 *
 * @param sql - Raw SQL script.
 * @returns Array of individual SQL statement strings.
 */
export function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let current = '';
  let inString: false | "'" | '"' = false;
  let inLineComment = false;
  let inBlockComment = false;
  let trigger = false;
  let triggerDepth = 0;

  for (let i = 0; i < sql.length; i++) {
    const char = sql[i];
    const nextChar = sql[i + 1];

    if (inLineComment) {
      if (char === '\n') inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (char === '*' && nextChar === '/') {
        inBlockComment = false;
        i++;
      }
      continue;
    }
    if (inString) {
      current += char;
      if (char === inString) {
        if (nextChar === inString) {
          // Escaped quote ('')
          current += nextChar;
          i++;
        } else {
          inString = false;
        }
      }
      continue;
    }

    if (char === '-' && nextChar === '-') {
      current += ' ';
      inLineComment = true;
      i++;
      continue;
    }
    if (char === '/' && nextChar === '*') {
      current += ' ';
      inBlockComment = true;
      i++;
      continue;
    }
    if (char === "'" || char === '"') {
      inString = char;
      current += char;
      continue;
    }

    if (/[A-Za-z_]/.test(char)) {
      let end = i + 1;
      while (end < sql.length && /[A-Za-z0-9_]/.test(sql[end])) end++;
      const word = sql.slice(i, end);
      current += word;
      const keyword = word.toUpperCase();
      if (/^CREATE\s+(?:(?:TEMP|TEMPORARY)\s+)?TRIGGER$/i.test(current.trim())) trigger = true;
      if (trigger) {
        if (keyword === 'BEGIN' || (triggerDepth > 0 && keyword === 'CASE')) triggerDepth++;
        else if (keyword === 'END' && triggerDepth > 0) triggerDepth--;
      }
      i = end - 1;
      continue;
    }
    if (char === ';') {
      if (trigger && triggerDepth > 0) { current += char; continue; }
      trigger = false;

      const trimmed = current.trim();
      if (trimmed) {
        statements.push(trimmed);
      }
      current = '';
      continue;
    }

    current += char;
  }

  const trimmed = current.trim();
  if (trimmed) {
    statements.push(trimmed);
  }

  return statements;
}
