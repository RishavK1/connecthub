import { z } from 'zod';
import { defineTool } from '../../integration-core/src/index.ts';
import { AppError } from '../../contracts/src/index.ts';

export const sheetsPermission = 'https://www.googleapis.com/auth/spreadsheets';
export const sheetsManifest = {
  slug: 'sheets', version: '1.0.0', apiVersion: 'v4; discovery revision 20261130',
  allowedHosts: ['sheets.googleapis.com'],
  auth: 'Separate Google OAuth Sheets grant plus openid/profile identity scopes. Identity uses a separate bounded OpenID userinfo client, never a document ID. Explicit spreadsheet IDs only; no Drive enumeration. Real OAuth/identity/refresh wiring is pending.',
  permissions: [sheetsPermission],
  docs: ['https://developers.google.com/workspace/sheets/api/guides/concepts',
    'https://developers.google.com/workspace/sheets/api/reference/rest/v4/spreadsheets/get',
    ...['get', 'batchGet', 'update', 'append'].map(method => `https://developers.google.com/workspace/sheets/api/reference/rest/v4/spreadsheets.values/${method}`)],
} as const;
const spreadsheetId = z.string().min(10).max(200).regex(/^[A-Za-z0-9_-]+$/);
const rangePattern = /^(?:[A-Za-z_][A-Za-z0-9_]{0,79}|'[A-Za-z0-9 _.-]{1,80}')!([A-Z]{1,3})([1-9]\d{0,6}):([A-Z]{1,3})([1-9]\d{0,6})$/;
function dimensions(value: string) {
  const match = rangePattern.exec(value);
  if (!match) return null;
  const col = (letters: string) => [...letters].reduce((n, letter) => n * 26 + letter.charCodeAt(0) - 64, 0);
  const rows = Number(match[4]) - Number(match[2]) + 1;
  const columns = col(match[3]!) - col(match[1]!) + 1;
  return rows > 0 && columns > 0 && rows * columns <= 1000 ? { rows, columns, cells: rows * columns } : null;
}
const boundedRange = z.string().min(6).max(120).regex(rangePattern).refine(value => dimensions(value) !== null, 'Specify an ordered rectangle of at most 1,000 cells.');
const scalar = z.union([z.string().max(4096), z.number().finite(), z.boolean()]);
const values = z.array(z.array(scalar).min(1).max(100)).min(1).max(100);
const writeSchema = z.strictObject({ spreadsheetId, range: boundedRange, values }).refine(args => {
  const box = dimensions(args.range);
  return !!box && args.values.length <= box.rows && args.values.every(row => row.length <= box.columns) &&
    args.values.reduce((sum, row) => sum + row.length, 0) <= 1000;
}, 'Values must fit the selected rectangle and the 1,000-cell limit.');
const sheetProperties = z.object({
  sheetId: z.number().int().nonnegative(), title: z.string().max(256), index: z.number().int().nonnegative().optional(),
  sheetType: z.string().max(40).optional(),
  gridProperties: z.object({ rowCount: z.number().int().nonnegative(), columnCount: z.number().int().nonnegative() }).optional(),
});
const metadata = z.object({
  spreadsheetId, properties: z.object({ title: z.string().max(256), locale: z.string().max(40).optional(), timeZone: z.string().max(100).optional() }),
  sheets: z.array(z.object({ properties: sheetProperties })).max(100),
});
const valueRange = z.object({ range: z.string().max(256), majorDimension: z.literal('ROWS').optional(),
  values: z.array(z.array(scalar).max(1000)).max(1000).default([]),
}).refine(value => value.values.reduce((sum, row) => sum + row.length, 0) <= 1000, 'Oversized provider values.');
const update = z.object({ spreadsheetId, updatedRange: z.string().max(256),
  updatedRows: z.number().int().min(0).max(1000).optional(), updatedColumns: z.number().int().min(0).max(1000).optional(),
  updatedCells: z.number().int().min(0).max(1000).optional(),
});
function checked<T>(schema: z.ZodType<T>, raw: unknown): T {
  const value = schema.safeParse(raw);
  if (!value.success) throw new AppError('PROVIDER_ERROR', 'Sheets returned an unsupported or oversized response.', 502);
  return value.data;
}
function meta(slug: string, title: string, description: string, risk: 'read' | 'write', example: Record<string, unknown>) {
  return { slug, toolkit: 'sheets', title, description, risk, requiredPermissions: [sheetsPermission], example };
}
const sampleId = 'fixture_spreadsheet_123';
const root = (id: string) => `/v4/spreadsheets/${id}`;
const fields = 'spreadsheetId,properties(title,locale,timeZone),sheets(properties(sheetId,title,index,sheetType,gridProperties(rowCount,columnCount)))';
function sameSpreadsheet<T extends { spreadsheetId: string }>(value: T, requested: string): T {
  if (value.spreadsheetId !== requested) throw new AppError('PROVIDER_ERROR', 'Sheets returned an unexpected spreadsheet.', 502);
  return value;
}
function boundedValues(value: z.infer<typeof valueRange>, requested: string) {
  const box = dimensions(requested)!;
  if (value.values.length > box.rows || value.values.some(row => row.length > box.columns)) throw new AppError('PROVIDER_ERROR', 'Sheets returned values outside the requested size.', 502);
  return value;
}
export const sheetsTools = [
  defineTool(meta('sheets_get_spreadsheet', 'Get spreadsheet', 'Read spreadsheet title and at most 100 sheet metadata entries, never grid data, comments, links or named ranges. Explicit spreadsheet ID required.', 'read', { spreadsheetId: sampleId }),
    z.strictObject({ spreadsheetId }), async (ctx, args) => ({
      requestId: ctx.requestId, data: sameSpreadsheet(checked(metadata, (await ctx.http.request({ method: 'GET', path: `${root(args.spreadsheetId)}?${new URLSearchParams({ includeGridData: 'false', fields })}`, safeRead: true })).data), args.spreadsheetId),
    })),
  defineTool(meta('sheets_get_values', 'Get values', 'Read one explicit sheet-qualified A1 rectangle of at most 1,000 cells. No whole columns, open ranges, named ranges or external references. Returns computed values, not formulas.', 'read', { spreadsheetId: sampleId, range: 'Sheet1!A1:B2' }),
    z.strictObject({ spreadsheetId, range: boundedRange }), async (ctx, args) => ({
      requestId: ctx.requestId, data: boundedValues(checked(valueRange, (await ctx.http.request({ method: 'GET', path: `${root(args.spreadsheetId)}/values/${encodeURIComponent(args.range)}?majorDimension=ROWS&valueRenderOption=UNFORMATTED_VALUE`, safeRead: true })).data), args.range),
    })),
  defineTool(meta('sheets_batch_get_values', 'Batch get values', 'Read 1–10 distinct bounded rectangles, at most 5,000 cells total. No implicit pagination, Drive lookup or arbitrary batch API.', 'read', { spreadsheetId: sampleId, ranges: ['Sheet1!A1:B2'] }),
    z.strictObject({ spreadsheetId, ranges: z.array(boundedRange).min(1).max(10) }).refine(args => new Set(args.ranges).size === args.ranges.length && args.ranges.reduce((sum, range) => sum + (dimensions(range)?.cells ?? 5001), 0) <= 5000, 'Duplicate or oversized batch ranges.'), async (ctx, args) => {
      const query = new URLSearchParams({ majorDimension: 'ROWS', valueRenderOption: 'UNFORMATTED_VALUE' });
      args.ranges.forEach(range => query.append('ranges', range));
      const result = checked(z.object({ spreadsheetId, valueRanges: z.array(valueRange).max(10) }), (await ctx.http.request({ method: 'GET', path: `${root(args.spreadsheetId)}/values:batchGet?${query}`, safeRead: true })).data);
      sameSpreadsheet(result, args.spreadsheetId);
      if (result.valueRanges.length !== args.ranges.length || result.valueRanges.reduce((sum, item) => sum + item.values.reduce((n, row) => n + row.length, 0), 0) > 5000) throw new AppError('PROVIDER_ERROR', 'Sheets batch result does not match the bounded request.', 502);
      result.valueRanges.forEach((value, index) => boundedValues(value, args.ranges[index]!));
      return { requestId: ctx.requestId, data: result };
    }),
  defineTool(meta('sheets_get_sheet_metadata', 'Get sheet metadata', 'Get metadata for one numeric sheet ID, without reading cells. Missing or inaccessible sheet returns a sanitized error.', 'read', { spreadsheetId: sampleId, sheetId: 0 }),
    z.strictObject({ spreadsheetId, sheetId: z.number().int().min(0).max(2147483647) }), async (ctx, args) => {
      const result = sameSpreadsheet(checked(metadata, (await ctx.http.request({ method: 'GET', path: `${root(args.spreadsheetId)}?${new URLSearchParams({ includeGridData: 'false', fields })}`, safeRead: true })).data), args.spreadsheetId);
      const sheet = result.sheets.find(item => item.properties.sheetId === args.sheetId);
      if (!sheet) throw new AppError('NOT_FOUND', 'Sheet unavailable in this spreadsheet.', 404);
      return { requestId: ctx.requestId, data: sheet.properties };
    }),
  defineTool(meta('sheets_update_values', 'Update values', 'Overwrite at most 1,000 cells inside an explicit rectangle using RAW input. Formula-like strings stay literal. Empty strings clear values; no formatting changes, conditional write or automatic retry.', 'write', { spreadsheetId: sampleId, range: 'Sheet1!A1:B2', values: [['Fixture', 1]] }),
    writeSchema, async (ctx, args) => ({ requestId: ctx.requestId, data: sameSpreadsheet(checked(update, (await ctx.http.request({
      method: 'PUT', path: `${root(args.spreadsheetId)}/values/${encodeURIComponent(args.range)}?valueInputOption=RAW&includeValuesInResponse=false`, safeRead: false,
      body: { range: args.range, majorDimension: 'ROWS', values: args.values },
    })).data), args.spreadsheetId) })),
  defineTool(meta('sheets_append_values', 'Append values', 'Append at most 1,000 RAW cells after the table detected in an explicit bounded rectangle. Google chooses the final destination and may grow the sheet; OVERWRITE can replace destination cells. No automatic retries or idempotency guarantee.', 'write', { spreadsheetId: sampleId, range: 'Sheet1!A1:B2', values: [['Fixture', 1]] }),
    writeSchema, async (ctx, args) => {
      const result = sameSpreadsheet(checked(z.object({ spreadsheetId, tableRange: z.string().max(256), updates: update }), (await ctx.http.request({
      method: 'POST', path: `${root(args.spreadsheetId)}/values/${encodeURIComponent(args.range)}:append?valueInputOption=RAW&insertDataOption=OVERWRITE&includeValuesInResponse=false`, safeRead: false,
      body: { range: args.range, majorDimension: 'ROWS', values: args.values },
      })).data), args.spreadsheetId);
      sameSpreadsheet(result.updates, args.spreadsheetId);
      return { requestId: ctx.requestId, data: result };
    }),
];
