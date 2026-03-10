import { useState, useCallback, useMemo } from 'react'
import { decode } from 'cborg'
import { ChevronRight, ChevronDown, AlertCircle, FileCode2, Tag } from 'lucide-react'
import './App.css'

/* ------------------------------------------------------------------ */
/*  Types                                                              */
/* ------------------------------------------------------------------ */

type DetectedFormat = 'hex' | 'base64' | 'base64url' | 'unknown'

interface ParseResult {
  data: unknown
  format: DetectedFormat
  error?: string
}

/* ------------------------------------------------------------------ */
/*  CBOR Tag wrapper & registry                                        */
/* ------------------------------------------------------------------ */

class CborTag {
  tag: number
  value: unknown
  constructor(tag: number, value: unknown) {
    this.tag = tag
    this.value = value
  }
}

/** Notable CBOR tags from draft-bormann-cbor-notable-tags-07 and RFC 8949 */
const TAG_DESCRIPTIONS: Record<number, string> = {
  // RFC 7049 / RFC 8949 core tags
  0: 'Standard date/time string',
  1: 'Epoch-based date/time',
  2: 'Positive bignum',
  3: 'Negative bignum',
  4: 'Decimal fraction',
  5: 'Bigfloat',
  // COSE (RFC 8152)
  16: 'COSE_Encrypt0',
  17: 'COSE_Mac0',
  18: 'COSE_Sign1',
  // Encoding hints
  21: 'Expected base64url encoding',
  22: 'Expected base64 encoding',
  23: 'Expected base16 encoding',
  24: 'Encoded CBOR data item',
  // URI and text
  32: 'URI',
  33: 'base64url text',
  34: 'base64 text',
  35: 'Regular expression',
  36: 'MIME message',
  // YANG-CBOR
  43: 'YANG bits',
  44: 'YANG enumeration',
  45: 'YANG identityref',
  46: 'YANG instance-identifier',
  47: 'YANG Schema Item iDentifier (sid)',
  // CWT
  61: 'CBOR Web Token (CWT)',
  // CBOR Sequence in bytes
  63: 'Encoded CBOR Sequence',
  // COSE (RFC 8152)
  96: 'COSE_Encrypt',
  97: 'COSE_Mac',
  98: 'COSE_Sign',
  // Date (RFC 8943)
  100: 'Date (days since epoch)',
  // Alternatives (Section 9.1 of draft-bormann-cbor-notable-tags-07)
  101: 'Alternative (uint + 128)',
  121: 'Alternative 0',
  122: 'Alternative 1',
  123: 'Alternative 2',
  124: 'Alternative 3',
  125: 'Alternative 4',
  126: 'Alternative 5',
  127: 'Alternative 6',
  // Geo coordinates
  103: 'Geographic coordinates',
  104: 'Geographic coordinate (WGS84)',
  // Typed arrays (RFC 8746)
  64: 'uint8 Typed Array',
  65: 'uint16 Typed Array (big-endian)',
  66: 'uint32 Typed Array (big-endian)',
  67: 'uint64 Typed Array (big-endian)',
  68: 'uint8 Typed Array (clamped)',
  69: 'uint16 Typed Array (little-endian)',
  70: 'uint32 Typed Array (little-endian)',
  71: 'uint64 Typed Array (little-endian)',
  72: 'sint8 Typed Array',
  73: 'sint16 Typed Array (big-endian)',
  74: 'sint32 Typed Array (big-endian)',
  75: 'sint64 Typed Array (big-endian)',
  77: 'sint16 Typed Array (little-endian)',
  78: 'sint32 Typed Array (little-endian)',
  79: 'sint64 Typed Array (little-endian)',
  80: 'float16 Typed Array (big-endian)',
  81: 'float32 Typed Array (big-endian)',
  82: 'float64 Typed Array (big-endian)',
  83: 'float128 Typed Array (big-endian)',
  84: 'float16 Typed Array (little-endian)',
  85: 'float32 Typed Array (little-endian)',
  86: 'float64 Typed Array (little-endian)',
  87: 'float128 Typed Array (little-endian)',
  // IP addresses
  52: 'IPv4 address',
  54: 'IPv6 address',
  260: 'Network Address (IPv4 or IPv6)',
  261: 'Network Address Prefix',
  // Stringref
  25: 'reference (stringref)',
  256: 'stringref namespace',
  // Shareable/shared
  28: 'shareable value',
  29: 'shared value reference',
  // Homogeneous
  258: 'Set (mathematical finite set)',
  // Binary MIME
  257: 'Binary MIME message',
  // Extended time (draft-ietf-cbor-time-tag)
  1001: 'Extended time',
  1004: 'RFC 3339 full-date string',
  // IoT
  110: 'Binary UUID (RFC 4122)',
  111: 'COSE_Key',
  112: 'COSE_KeySet',
  120: 'IoT data point',
  // Identifier/other
  37: 'Binary UUID',
  38: 'Language-tagged string',
  39: 'Identifier',
  // Self-describe
  55799: 'Self-Described CBOR',
  55800: 'Self-Described CBOR Sequence',
}

/** Build cborg tags option: a sparse array of handler functions */
function buildTagHandlers(): ((value: unknown) => CborTag)[] {
  const handlers: ((value: unknown) => CborTag)[] = []
  for (const tagStr of Object.keys(TAG_DESCRIPTIONS)) {
    const t = Number(tagStr)
    handlers[t] = (value: unknown) => new CborTag(t, value)
  }
  // Also handle some common unregistered/high tags generically
  // We'll catch any remaining with the allowUnknownTags approach below
  return handlers
}

const TAG_HANDLERS = buildTagHandlers()

/* ------------------------------------------------------------------ */
/*  Decoding helpers                                                   */
/* ------------------------------------------------------------------ */

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/\s+/g, '')
  const bytes = new Uint8Array(clean.length / 2)
  for (let i = 0; i < clean.length; i += 2) {
    bytes[i / 2] = parseInt(clean.substring(i, i + 2), 16)
  }
  return bytes
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i)
  }
  return bytes
}

function base64urlToStandard(b64url: string): string {
  let s = b64url.replace(/-/g, '+').replace(/_/g, '/')
  while (s.length % 4 !== 0) s += '='
  return s
}

function isHex(input: string): boolean {
  return /^(0x)?[0-9a-fA-F\s]+$/.test(input.trim()) && input.replace(/\s+/g, '').length % 2 === 0
}

function isBase64(input: string): boolean {
  return /^[A-Za-z0-9+/\s]+=*\s*$/.test(input.trim())
}

function isBase64Url(input: string): boolean {
  return /^[A-Za-z0-9_-\s]+={0,2}\s*$/.test(input.trim())
}

/** Decode options that preserve tags */
const DECODE_OPTIONS = { tags: TAG_HANDLERS, useMaps: true }

function detectAndDecode(input: string): ParseResult {
  const trimmed = input.trim()
  if (!trimmed) return { data: undefined, format: 'unknown', error: 'Empty input' }

  // Strip optional 0x prefix for hex
  const maybeHex = trimmed.startsWith('0x') || trimmed.startsWith('0X') ? trimmed.slice(2) : trimmed

  // Collect last decode error for display
  let lastError = ''

  // Try hex first
  if (isHex(maybeHex)) {
    try {
      const bytes = hexToBytes(maybeHex)
      const data = decode(bytes, DECODE_OPTIONS)
      return { data, format: 'hex' }
    } catch (e) { lastError = e instanceof Error ? e.message : String(e) }
  }

  // Try base64url
  if (isBase64Url(trimmed)) {
    try {
      const std = base64urlToStandard(trimmed.replace(/\s+/g, ''))
      const bytes = base64ToBytes(std)
      const data = decode(bytes, DECODE_OPTIONS)
      return { data, format: 'base64url' }
    } catch (e) { lastError = lastError || (e instanceof Error ? e.message : String(e)) }
  }

  // Try standard base64
  if (isBase64(trimmed)) {
    try {
      const bytes = base64ToBytes(trimmed.replace(/\s+/g, ''))
      const data = decode(bytes, DECODE_OPTIONS)
      return { data, format: 'base64' }
    } catch (e) { lastError = lastError || (e instanceof Error ? e.message : String(e)) }
  }

  const msg = lastError
    ? `CBOR decode error: ${lastError}`
    : 'Could not detect a valid CBOR encoding. Supported formats: hex, base64, base64url.'
  return { data: undefined, format: 'unknown', error: msg }
}

/* ------------------------------------------------------------------ */
/*  Value type helpers                                                 */
/* ------------------------------------------------------------------ */

function getTypeName(value: unknown): string {
  if (value instanceof CborTag) {
    const desc = TAG_DESCRIPTIONS[value.tag]
    return desc ? `Tag(${value.tag}) ${desc}` : `Tag(${value.tag})`
  }
  if (value === null) return 'null'
  if (value === undefined) return 'undefined'
  if (typeof value === 'boolean') return 'boolean'
  if (typeof value === 'number') return 'number'
  if (typeof value === 'bigint') return 'bigint'
  if (typeof value === 'string') return 'string'
  if (value instanceof Uint8Array) return `Uint8Array(${value.length})`
  if (value instanceof ArrayBuffer) return `ArrayBuffer(${value.byteLength})`
  if (Array.isArray(value)) return `Array(${value.length})`
  if (value instanceof Map) return `Map(${value.size})`
  if (value instanceof Set) return `Set(${value.size})`
  if (typeof value === 'object') return `Object`
  return typeof value
}

function getTypeColor(value: unknown): string {
  if (value instanceof CborTag) return 'text-cyan-400'
  if (value === null || value === undefined) return 'text-gray-500'
  if (typeof value === 'boolean') return 'text-blue-400'
  if (typeof value === 'number' || typeof value === 'bigint') return 'text-green-400'
  if (typeof value === 'string') return 'text-orange-400'
  if (value instanceof Uint8Array || value instanceof ArrayBuffer) return 'text-purple-400'
  return 'text-gray-300'
}

function isExpandable(value: unknown): boolean {
  if (value instanceof CborTag) return true
  if (value === null || value === undefined) return false
  if (Array.isArray(value)) return value.length > 0
  if (value instanceof Map) return value.size > 0
  if (value instanceof Set) return value.size > 0
  if (value instanceof Uint8Array) return value.length > 0
  if (typeof value === 'object') return Object.keys(value as Record<string, unknown>).length > 0
  return false
}

/** Format semantic preview for well-known tags */
function formatTagSemantic(tag: CborTag): string | null {
  const v = tag.value
  switch (tag.tag) {
    case 0: // date/time string
      return typeof v === 'string' ? v : null
    case 1: // epoch
      if (typeof v === 'number') {
        try { return new Date(v * 1000).toISOString() } catch { return null }
      }
      return null
    case 2: // positive bignum
      if (v instanceof Uint8Array) {
        const hex = Array.from(v).map(b => b.toString(16).padStart(2, '0')).join('')
        return `0x${hex}`
      }
      return null
    case 3: // negative bignum
      if (v instanceof Uint8Array) {
        const hex = Array.from(v).map(b => b.toString(16).padStart(2, '0')).join('')
        return `-1 - 0x${hex}`
      }
      return null
    case 32: // URI
      return typeof v === 'string' ? v : null
    case 35: // regex
      return typeof v === 'string' ? `/${v}/` : null
    case 100: // date (days since epoch)
      if (typeof v === 'number') {
        try { return new Date(v * 86400000).toISOString().slice(0, 10) } catch { return null }
      }
      return null
    case 1004: // RFC 3339 full-date
      return typeof v === 'string' ? v : null
    default:
      return null
  }
}

function formatPreview(value: unknown, maxLen = 80): string {
  if (value instanceof CborTag) {
    const semantic = formatTagSemantic(value)
    if (semantic) return semantic
    // Fall through to show the inner value preview
    return formatPreview(value.value, maxLen)
  }
  if (value === null) return 'null'
  if (value === undefined) return 'undefined'
  if (typeof value === 'boolean') return String(value)
  if (typeof value === 'number') return String(value)
  if (typeof value === 'bigint') return String(value) + 'n'
  if (typeof value === 'string') {
    const escaped = JSON.stringify(value)
    if (escaped.length > maxLen) return escaped.slice(0, maxLen - 3) + '...'
    return escaped
  }
  if (value instanceof Uint8Array) {
    const hex = Array.from(value.slice(0, 16)).map(b => b.toString(16).padStart(2, '0')).join(' ')
    return value.length > 16 ? `[${hex} ...]` : `[${hex}]`
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return '[]'
    return `[...]`
  }
  if (value instanceof Map) {
    if (value.size === 0) return 'Map(0) {}'
    return `Map(${value.size}) {...}`
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value as Record<string, unknown>)
    if (keys.length === 0) return '{}'
    return `{...}`
  }
  return String(value)
}

/** Format a Map key for display (handles Uint8Array, numbers, etc.) */
function formatMapKey(key: unknown): string | number {
  if (typeof key === 'string') return key
  if (typeof key === 'number') return key
  if (typeof key === 'bigint') return String(key) + 'n'
  if (key instanceof Uint8Array) {
    const hex = Array.from(key).map(b => b.toString(16).padStart(2, '0')).join('')
    return `h'${hex}'`
  }
  if (typeof key === 'boolean') return String(key)
  if (key === null) return 'null'
  return String(key)
}

function getEntries(value: unknown): [string | number, unknown][] {
  if (value instanceof CborTag) {
    // Show the inner value as a single child called "value"
    return [['value', value.value]]
  }
  if (Array.isArray(value)) return value.map((v, i) => [i, v])
  if (value instanceof Map) return Array.from(value.entries()).map(([k, v]) => [formatMapKey(k), v])
  if (value instanceof Set) return Array.from(value).map((v, i) => [i, v])
  if (value instanceof Uint8Array) {
    // Show bytes in groups
    return Array.from(value).map((b, i) => [i, b])
  }
  if (typeof value === 'object' && value !== null) {
    return Object.entries(value as Record<string, unknown>)
  }
  return []
}

/* ------------------------------------------------------------------ */
/*  Tree Node Component (Chrome DevTools style)                        */
/* ------------------------------------------------------------------ */

function TreeNode({
  label,
  value,
  depth = 0,
  defaultOpen = false,
}: {
  label: string | number
  value: unknown
  depth?: number
  defaultOpen?: boolean
}) {
  const [open, setOpen] = useState(defaultOpen)
  const expandable = isExpandable(value)
  const entries = useMemo(() => (open ? getEntries(value) : []), [open, value])
  const typeName = getTypeName(value)
  const typeColor = getTypeColor(value)

  return (
    <div className="select-text">
      {/* Node row */}
      <div
        className="flex items-center gap-0.5 py-px hover:bg-white/5 cursor-default group"
        style={{ paddingLeft: `${depth * 16}px` }}
        onClick={() => expandable && setOpen(!open)}
      >
        {/* Arrow */}
        <span className="w-4 h-5 flex items-center justify-center flex-shrink-0">
          {expandable ? (
            open ? (
              <ChevronDown size={12} className="text-gray-400" />
            ) : (
              <ChevronRight size={12} className="text-gray-400" />
            )
          ) : null}
        </span>

        {/* Key */}
        <span className="text-violet-300 shrink-0">{label}</span>
        <span className="text-gray-500 mx-0.5">:</span>

        {/* Tag badge */}
        {value instanceof CborTag && (
          <span className="inline-flex items-center gap-0.5 px-1.5 py-0 rounded text-xs font-medium bg-cyan-500/15 text-cyan-400 border border-cyan-500/25 mr-1 shrink-0">
            <Tag size={10} className="inline" />
            {value.tag}
          </span>
        )}

        {/* Value preview */}
        {expandable && !open ? (
          <span className="text-gray-400 truncate">
            <span className="text-gray-500 text-xs mr-1">{typeName}</span>
            {formatPreview(value)}
          </span>
        ) : expandable && open ? (
          <span className="text-gray-500 text-xs">{typeName}</span>
        ) : (
          <span className={`${typeColor} truncate`}>{formatPreview(value)}</span>
        )}
      </div>

      {/* Children */}
      {open && entries.map(([key, val]) => (
        <TreeNode
          key={String(key)}
          label={key}
          value={val}
          depth={depth + 1}
        />
      ))}

      {/* Closing bracket for expanded containers */}
      {open && expandable && (
        <div
          className="text-gray-500 py-px"
          style={{ paddingLeft: `${depth * 16 + 16}px` }}
        >
          {Array.isArray(value) || value instanceof Uint8Array
            ? ']'
            : value instanceof Map
            ? '}'
            : '}'}
        </div>
      )}
    </div>
  )
}

/* ------------------------------------------------------------------ */
/*  Root Inspector                                                     */
/* ------------------------------------------------------------------ */

function Inspector({ data }: { data: unknown }) {
  // If root is expandable, render it opened by default
  if (isExpandable(data)) {
    return (
      <div className="font-mono text-sm leading-relaxed">
        <TreeNode label="root" value={data} depth={0} defaultOpen={true} />
      </div>
    )
  }

  // Primitive root
  return (
    <div className="font-mono text-sm leading-relaxed">
      <TreeNode label="root" value={data} depth={0} />
    </div>
  )
}

/* ------------------------------------------------------------------ */
/*  Sample data                                                        */
/* ------------------------------------------------------------------ */

const SAMPLE_HEX = 'a5636167651819646e616d65644a6f686e6566726f6e74f5656974656d7382a2647479706564483235366576616c75656430783030a2647479706564483235366576616c75656430783131686d65746164617461a363666f6f6362617265636f756e74182a666e6573746564a2616101616283f5f4f6'

/* ------------------------------------------------------------------ */
/*  App                                                                */
/* ------------------------------------------------------------------ */

function App() {
  const [input, setInput] = useState(SAMPLE_HEX)

  const result: ParseResult = useMemo(() => {
    return detectAndDecode(input)
  }, [input])

  const handleChange = useCallback((e: React.ChangeEvent<HTMLTextAreaElement>) => {
    setInput(e.target.value)
  }, [])

  const formatBadge = (fmt: DetectedFormat) => {
    const colors: Record<DetectedFormat, string> = {
      hex: 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30',
      base64: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
      base64url: 'bg-purple-500/20 text-purple-400 border-purple-500/30',
      unknown: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
    }
    return (
      <span className={`px-2 py-0.5 rounded text-xs border ${colors[fmt]}`}>
        {fmt}
      </span>
    )
  }

  return (
    <div className="h-screen flex flex-col bg-gray-950 text-gray-200">
      {/* Header */}
      <header className="flex items-center gap-2 px-4 py-2 bg-gray-900 border-b border-gray-800 shrink-0">
        <FileCode2 size={18} className="text-violet-400" />
        <h1 className="text-sm font-semibold tracking-wide text-gray-200">CBOR Explorer</h1>
        <div className="ml-auto flex items-center gap-3 text-xs text-gray-500">
          {result.format !== 'unknown' && (
            <span className="flex items-center gap-1.5">
              Detected: {formatBadge(result.format)}
            </span>
          )}
        </div>
      </header>

      {/* Main panels */}
      <div className="flex flex-1 min-h-0">
        {/* Left: Input panel */}
        <div className="w-1/2 flex flex-col border-r border-gray-800">
          <div className="px-3 py-1.5 bg-gray-900/50 border-b border-gray-800 text-xs text-gray-400 font-medium flex items-center justify-between">
            <span>Input (hex / base64 / base64url)</span>
            <button
              onClick={() => setInput('')}
              className="text-gray-500 hover:text-gray-300 transition-colors"
            >
              Clear
            </button>
          </div>
          <textarea
            className="flex-1 bg-gray-950 text-gray-300 font-mono text-sm p-3 resize-none outline-none placeholder:text-gray-700 selection:bg-violet-500/30"
            value={input}
            onChange={handleChange}
            placeholder="Paste CBOR data here (hex, base64, or base64url encoded)..."
            spellCheck={false}
          />
        </div>

        {/* Right: Inspector panel */}
        <div className="w-1/2 flex flex-col">
          <div className="px-3 py-1.5 bg-gray-900/50 border-b border-gray-800 text-xs text-gray-400 font-medium">
            Inspector
          </div>
          <div className="flex-1 overflow-auto p-3">
            {result.error ? (
              <div className="flex items-start gap-2 text-sm text-red-400/80">
                <AlertCircle size={16} className="mt-0.5 shrink-0" />
                <span>{result.error}</span>
              </div>
            ) : (
              <Inspector data={result.data} />
            )}
          </div>
        </div>
      </div>
    </div>
  )
}

export default App
