/** Cuts a window around an offset in a decoded source file, preserving line and column coordinates. */
export const VIEW = 1_500_000;

export function sliceFileText(whole: string, offset: number, view = VIEW): { text: string; firstLine: number; firstColumn: number; clipped: boolean } {
  let from = 0;
  if (whole.length > view) {
    from = Math.min(whole.length, Math.max(0, offset - Math.floor(view / 2)));
    const lineStart = whole.lastIndexOf("\n", from) + 1;
    if (from - lineStart < view / 4) from = lineStart;
  }
  let firstLine = 1;
  for (let i = whole.indexOf("\n"); i >= 0 && i < from; i = whole.indexOf("\n", i + 1)) firstLine++;
  // String.prototype.lastIndexOf clamps a negative start index to 0, which would return 0 if whole starts with "\n".
  const firstColumn = from === 0 ? 0 : from - (whole.lastIndexOf("\n", from - 1) + 1);
  return { text: whole.slice(from, from + view), firstLine, firstColumn, clipped: whole.length > view };
}
