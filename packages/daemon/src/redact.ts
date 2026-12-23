/** Credentials recognizable by shape alone. Callers add the values they know about. */
import { CREDENTIAL_SHAPES } from "@agentrail/sandbox";

export function redactCredentials(text: string): string {
  return CREDENTIAL_SHAPES.reduce((out, shape) => out.replace(shape, "[redacted]"), text);
}
