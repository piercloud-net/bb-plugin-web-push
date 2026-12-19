// SPDX-License-Identifier: MIT
// Copyright 2026 Pier Carlo Cadoppi
//
// Bounding the text is a privacy control, not a layout tidy-up: an unbounded
// body is a size channel (Q3) and a lock screen is four lines. Both halves of
// the bound are here, and the suite holds them.
import { MAX_TEXT_BYTES, MAX_TITLE_BYTES } from "./shared.ts";

/** Cut to a byte budget without ever splitting a UTF-8 code point. */
export function truncateUtf8(text: string, maxBytes: number): string {
  if (typeof text !== "string") return "";
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return text;
  let out = "";
  let used = 0;
  for (const point of text) {
    const size = Buffer.byteLength(point, "utf8");
    if (used + size > maxBytes) break;
    out += point;
    used += size;
  }
  return out;
}

/** Cut to a byte budget, then back to the last word boundary when that is a
 * cheap cut (more than half the remaining text survives), then mark the cut
 * with an ellipsis so a reader knows the finding continues on the slice. */
export function boundText(text: string, maxBytes: number = MAX_TEXT_BYTES): string {
  const budget = Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : MAX_TEXT_BYTES;
  const whole = typeof text === "string" ? text : "";
  if (Buffer.byteLength(whole, "utf8") <= budget) return whole;
  const cut = truncateUtf8(whole, budget);
  const space = cut.lastIndexOf(" ");
  const word = space > 0 && space >= Math.floor(cut.length / 2) ? cut.slice(0, space) : cut;
  const ellipsis = "\u2026";
  const room = budget - Buffer.byteLength(ellipsis, "utf8");
  const body = Buffer.byteLength(word, "utf8") > room ? truncateUtf8(word, room) : word;
  return (body + ellipsis);
}

/** The visible text of one push: a title that stays a title, and a body that
 * carries whatever budget the title left, so title + body <= MAX_TEXT_BYTES
 * measured in bytes rather than in characters. */
export function composeText(input: { title?: unknown; body?: unknown }): { title: string; body: string } {
  const rawTitle = typeof input.title === "string" ? input.title.trim() : "";
  const rawBody = typeof input.body === "string" ? input.body.trim() : "";
  const title = boundText(rawTitle, MAX_TITLE_BYTES);
  const room = Math.max(0, MAX_TEXT_BYTES - Buffer.byteLength(title, "utf8"));
  const body = room === 0 ? "" : boundText(rawBody, room);
  return { title, body };
}

/** A deep link inside bb (Q5) or nothing. A URL we cannot bound is not a link
 * we will show on a lock screen. */
export function boundUrl(url: unknown, maxBytes: number): string {
  if (typeof url !== "string") return "";
  const trimmed = url.trim();
  if (trimmed === "" || !trimmed.startsWith("/") || trimmed.startsWith("//")) return "";
  return truncateUtf8(trimmed, maxBytes);
}
