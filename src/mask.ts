/**
 * Keep just enough of a secret to recognize it in a report, never enough to
 * use it. The middle is always replaced with a fixed-width mask, so the mask
 * itself does not leak the length of the value either.
 */
export function maskSecret(value: string): string {
  if (value.length <= 8) return "*".repeat(8);
  const keep = value.length >= 16 ? 4 : 2;
  return `${value.slice(0, keep)}${"*".repeat(8)}${value.slice(-keep)}`;
}
