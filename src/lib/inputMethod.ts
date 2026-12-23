/**
 * True for a key press that belongs to an input method (Japanese, Chinese, …): Enter that confirms
 * the word being typed, or Escape that gives it up. WebKit ends the word before it reports the key,
 * so the key code has to tell.
 */
export const isInputMethodKey = (e: { isComposing: boolean; keyCode: number }): boolean => e.isComposing || e.keyCode === 229;
