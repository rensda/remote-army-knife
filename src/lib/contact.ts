/** Where people can support RAK and send wishes (shown in "About"). */
export const SUPPORT_URL = "https://paypal.me/reneleitner";
export const FEEDBACK_MAIL = "rene@leitner.live";

/** A new mail to the author, subject and RAK version filled in. */
export function featureRequestMailto(version: string): string {
  const subject = encodeURIComponent("RAK Feature Request");
  const body = encodeURIComponent(`RAK ${version}\n\n`);
  return `mailto:${FEEDBACK_MAIL}?subject=${subject}&body=${body}`;
}
