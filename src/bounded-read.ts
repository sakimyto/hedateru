// SPDX-License-Identifier: MIT
// Read a regular file through one descriptor, never more than `maxBytes`: no size race, no FIFO hang, no symlink swap when asked.
import { Buffer } from "node:buffer";
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";

export type BoundedRead = { readonly ok: true; readonly text: string } | { readonly ok: false; readonly reason: "unreadable" | "not-a-file" | "too-large" };

export function readBoundedFile(path: string, maxBytes: number, options: { readonly noFollow?: boolean } = {}): BoundedRead {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | (options.noFollow ? (constants.O_NOFOLLOW ?? 0) : 0) | (constants.O_NONBLOCK ?? 0));
  } catch {
    return { ok: false, reason: "unreadable" };
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) return { ok: false, reason: "not-a-file" };
    if (stat.size > maxBytes) return { ok: false, reason: "too-large" };
    const buffer = Buffer.alloc(maxBytes + 1);
    let length = 0;
    while (length < buffer.length) {
      const read = readSync(fd, buffer, length, buffer.length - length, null);
      if (read === 0) break;
      length += read;
    }
    if (length > maxBytes) return { ok: false, reason: "too-large" };
    return { ok: true, text: buffer.subarray(0, length).toString("utf8") };
  } catch {
    return { ok: false, reason: "unreadable" };
  } finally {
    closeSync(fd);
  }
}
