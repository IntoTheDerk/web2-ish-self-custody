import { executePqcOperation } from "./kalvoraPqcCustody.js";
import type { PqcOperation } from "./kalvoraPqc.js";

const scope = self as unknown as {
  addEventListener(
    type: "message",
    handler: (event: MessageEvent<PqcOperation>) => void,
    options: { once: true },
  ): void;
  postMessage(message: unknown): void;
  close(): void;
};

scope.addEventListener("message", async ({ data }) => {
  try {
    scope.postMessage({ ok: true, value: await executePqcOperation(data) });
  } catch (error) {
    scope.postMessage({
      ok: false,
      error: error instanceof Error ? error.message : "Multi-PQC wallet operation failed.",
    });
  } finally {
    scope.close();
  }
}, { once: true });
