// The provider imports WorkerEntrypoint and src/index.ts extends DurableObject from the Workers runtime.
// Node tests run offline against these minimal stand-ins.
export class WorkerEntrypoint {}

export class DurableObject<Env = unknown> {
  protected ctx: DurableObjectState;
  protected env: Env;

  constructor(ctx: DurableObjectState, env: Env) {
    this.ctx = ctx;
    this.env = env;
  }
}
