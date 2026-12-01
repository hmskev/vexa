/** Fail closed when Meet rejects startup or navigates away from a meeting.
 * Never interact with marketing/sign-in forms as though they were a lobby.
 */
export function googleMeetPageFailure(rawUrl: string, startupError?: string): string | null {
  if (startupError && /The caller does not have permission/i.test(startupError)) {
    return "Google Meet refused this browser before admission (403: The caller does not have permission). Check meeting guest access or provision an authorized Google browser profile.";
  }
  let url: URL;
  try { url = new URL(rawUrl); } catch { return "Google Meet browser has an invalid page URL."; }
  if (url.protocol !== "https:" || url.hostname !== "meet.google.com" || !/^\/[a-z]{3}-[a-z]{4}-[a-z]{3}\/?$/.test(url.pathname)) {
    // Do not include query strings, which can carry sign-in capabilities.
    return `Google Meet left the meeting page (${url.hostname}${url.pathname}); no admission request was sent.`;
  }
  return null;
}
