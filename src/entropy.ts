/**
 * Shannon entropy in bits per character of `value`.
 *
 * Used to tell random-looking secrets apart from words and placeholders:
 * English text sits around 3 bits per character over a line, a random
 * base64 string sits above 4.
 */
export function shannonEntropy(value: string): number {
  const chars = Array.from(value);
  if (chars.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const char of chars) counts.set(char, (counts.get(char) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / chars.length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}
