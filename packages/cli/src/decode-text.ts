/**
 * Text as the agent reads it. A stray byte from another encoding, such as a
 * Windows-1252 dash, is shown as U+FFFD, which is what the agent's own reader
 * does with it. Text that is mostly something else is refused: throws.
 */
export function decodeText(bytes: Uint8Array): string {
  try { return new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
  catch (err) {
    const text = new TextDecoder("utf-8").decode(bytes);
    if ((text.split("\uFFFD").length - 1) * 100 > text.length) throw err;
    return text;
  }
}
