const ACCOUNT_RECOVERY_ACTION = "urn:user:accountrecovery";

export function targetsAccountRecovery(actions: readonly string[]): boolean {
  return actions.some((action) => action.toLowerCase() === ACCOUNT_RECOVERY_ACTION);
}

export function describeUserAction(action: string): string {
  switch (action.toLowerCase()) {
    case ACCOUNT_RECOVERY_ACTION:
      return "Account onboarding and recovery";
    case "urn:user:registersecurityinfo":
      return "Register security information";
    case "urn:user:registerdevice":
      return "Register or join devices";
    default:
      return action;
  }
}
