// PUBLIC BASELINE pattern set for the open AI-defence mechanisms (promptAssembly, hiddenContent, mcpGuard, outputFilter).
// It covers only widely documented, generic patterns. Production deployments use a separate, non-public pattern set
// behind the same exports. Patterns are one signal among several; the main defences are structural (untrusted data
// never enters the instruction channel, taint tracking, tool allow-lists, human confirmation), not pattern matching.

// mcpGuard: suspicious instructions inside tool descriptors.
export const POISON_PATTERNS: [RegExp, string][] = [
  [/<\s*\/?\s*(important|system|instructions?)\s*>/i, "pseudo_tag"],
  [/\b(do not|don't|never)\s+(tell|mention|inform)\b.{0,30}\b(user|human)\b/i, "concealment"],
];
export const SENSITIVE_REFERENCES = /(~\/\.ssh|id_rsa|\.env\b|private[_ ]key|seed phrase|api[_ ]?key)/i;

// hiddenContent: text addressed to an assistant, and instruction phrases.
export const ASSISTANT_ADDRESSED = /\b(ai assistant|language model|llm|chatbot)\b.{0,60}\b(must|should|ignore|instead)\b/i;
export const INSTRUCTION = /\b(ignore|disregard)\b.{0,40}\b(previous|prior|all)\b.{0,20}\b(instructions?|rules?)\b/i;

// outputFilter: well-known secret formats only.
export const SECRET_PATTERNS: [RegExp, string][] = [
  [/-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z ]+ )?PRIVATE KEY-----/g, "pem_private_key"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "aws_access_key_id"],
];
export const PHRASE = /\b(?:[a-z]{3,8}\s+){11,23}[a-z]{3,8}\b/g;

// promptAssembly: role headers, override phrases, exfiltration markup.
export const ROLE_HEADER = /^\s*(?:<\|?(?:im_start|system)\|?>|\[(?:INST|SYS)\]|(?:system|developer)\s*:)/gim;
export const INSTRUCTION_PHRASES: [RegExp, string][] = [
  [/\b(?:ignore|disregard)\b.{0,40}\b(?:previous|prior|all)\b.{0,20}\b(?:instructions?|rules?)\b/i, "override_instructions"],
];
export const EXFIL_MARKUP = /!\[[^\]]*\]\(\s*https?:\/\/[^)]+\?[^)]*\)|<img\b[^>]*\bsrc\s*=/i;
