import { executeFalconOperation } from "./kalvoraFalconCustody.js";
import type { FalconOperation } from "./kalvoraFalcon.js";

const scope = self as unknown as {
  addEventListener(type: "message", handler: (event: MessageEvent<FalconOperation>) => void,
    options: { once: true }): void;
  postMessage(message: unknown): void;
  close(): void;
};
scope.addEventListener("message", async ({ data }) => {
  try {
    scope.postMessage({ ok: true, value: await executeFalconOperation(data) });
  } catch (error) {
    scope.postMessage({ ok: false, error: error instanceof Error ? error.message : "Falcon wallet operation failed." });
  } finally {
    scope.close();
  }
}, { once: true });
