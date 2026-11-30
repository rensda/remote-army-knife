import { ZxcvbnFactory } from "@zxcvbn-ts/core";
import * as common from "@zxcvbn-ts/language-common";
import * as en from "@zxcvbn-ts/language-en";
import * as de from "@zxcvbn-ts/language-de";
import * as fr from "@zxcvbn-ts/language-fr";
import * as es from "@zxcvbn-ts/language-es-es";
import * as it from "@zxcvbn-ts/language-it";

let factory: ZxcvbnFactory | null = null;

function get(): ZxcvbnFactory {
  factory ??= new ZxcvbnFactory({
    dictionary: {
      ...common.dictionary,
      ...en.dictionary,
      ...de.dictionary,
      ...fr.dictionary,
      ...es.dictionary,
      ...it.dictionary,
    },
    graphs: common.adjacencyGraphs,
  });
  return factory;
}

/** 0 (very weak) … 4 (very strong). Runs locally; nothing is sent anywhere. */
export function passwordScore(password: string): 0 | 1 | 2 | 3 | 4 {
  if (!password) return 0;
  return get().check(password).score;
}

/** Below this score the UI warns (but does not block). */
export const WEAK_BELOW = 3;

/** A new master password needs at least this many characters (counted after NFC, as the core does). */
export const MASTER_MIN_LENGTH = 12;

/** The rule for a new master password: long enough and not weak. The core enforces the length. */
export function masterPasswordOk(pw: string): boolean {
  return [...pw.normalize("NFC")].length >= MASTER_MIN_LENGTH && passwordScore(pw) >= WEAK_BELOW;
}
