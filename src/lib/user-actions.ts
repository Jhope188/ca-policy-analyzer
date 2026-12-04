const ACCOUNT_RECOVERY_ACTION = "urn:user:accountrecovery";

export function targetsAccountRecovery(actions: readonly string[]): boolean {
  return actions.some((action) => action.toLowerCase() === ACCOUNT_RECOVERY_ACTION);
}

export function describeUserAction(action: string): string {
  return action.toLowerCase() === ACCOUNT_RECOVERY_ACTION
    ? "Account onboarding and recovery"
    : action;
}
