const ACCESS_TOKEN_KEY = "securegate.access-token";
const APPLICATION_ID_KEY = "securegate.application-id";

export function getAccessToken(): string | null {
  return typeof window === "undefined" ? null : window.sessionStorage.getItem(ACCESS_TOKEN_KEY);
}

export function getSelectedApplicationId(): string | null {
  return typeof window === "undefined" ? null : window.sessionStorage.getItem(APPLICATION_ID_KEY);
}

export function setAuthSession(token: string | null, applicationId: string | null): void {
  if (typeof window === "undefined") return;
  if (token) window.sessionStorage.setItem(ACCESS_TOKEN_KEY, token);
  else window.sessionStorage.removeItem(ACCESS_TOKEN_KEY);
  setSelectedApplicationId(applicationId);
}

export function setSelectedApplicationId(applicationId: string | null): void {
  if (typeof window === "undefined") return;
  if (applicationId) window.sessionStorage.setItem(APPLICATION_ID_KEY, applicationId);
  else window.sessionStorage.removeItem(APPLICATION_ID_KEY);
}
