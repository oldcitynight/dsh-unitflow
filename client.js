// SPDX-License-Identifier: GPL-3.0-only
// Generated from client.source.mjs with vendored standalone PartialArguments.
// Upstream PartialArguments license: DSH-VALUES-LICENSE.txt.
window.__ModuleLoader__.load({id:"dsh-unitflow",factory(require){
const __UNITFLOW_RPC_MODE__ = "resource";
// SPDX-License-Identifier: MIT
// Vendored standalone PartialArguments & assertNever from @deepseek-ai/dsh-util-values.
// License attribution: DSH-VALUES-LICENSE.txt (Copyright (c) 2026 DeepSeek).

function assertNever(value, context) {
	const rendered = JSON.stringify(value) ?? String(value);
	throw new Error(`unreachable variant${context ? ` in ${context}` : ""}: ${rendered}`);
}

//#region lib/types/partial-json.js
/**
* Lazily scanned view of one JSON object's top-level fields, built from text
* that may still be streaming or from an already parsed object. Nothing is
* scanned until a reader asks; the view remembers every question it answered
* and reports changed answers when the owner refreshes for publication.
* Used for model tool-call arguments: a row reads the fields it
* cares about at whatever granularity it displays, at every stage of the call.
* @module @deepseek-ai/dsh-util-values/src/partial-json
*/
const SIMPLE_ESCAPES = {
	"\"": "\"",
	"\\": "\\",
	"/": "/",
	b: "\b",
	f: "\f",
	n: "\n",
	r: "\r",
	t: "	"
};
const CONTENT_ESCAPE = /[\\\u0000-\u001f]/u;
function isWhitespace(c) {
	return c === " " || c === "\n" || c === "\r" || c === "	";
}
function isHex(c) {
	return c >= "0" && c <= "9" || c >= "a" && c <= "f" || c >= "A" && c <= "F";
}
/**
* The view. A streaming instance grows through {@link PartialArguments.append};
* {@link PartialArguments.fromText} and {@link PartialArguments.fromObject} build
* sealed instances over a finished call. Every reader is total: an absent or
* differently typed field answers `undefined` (or `false`), never throws.
*/
var PartialArguments = class PartialArguments {
	/** The view of a call with no arguments available. */
	static EMPTY = PartialArguments.fromObject({});
	/**
	* View finished argument text without scanning it until a reader asks.
	* @param text - the complete argument JSON text.
	* @returns a sealed view.
	*/
	static fromText(text) {
		const view = new PartialArguments();
		view.append(text);
		view.sealed = true;
		return view;
	}
	/**
	* View an already parsed argument payload, such as a PTC dispatch object.
	* @param value - the parsed argument value.
	* @returns a sealed view; a non-object payload has no fields.
	*/
	static fromObject(value) {
		const view = new PartialArguments();
		view.object = typeof value === "object" && value !== null && !Array.isArray(value) ? value : {};
		view.sealed = true;
		return view;
	}
	/**
	* The source: text so far or a parsed object, plus whether it can still grow.
	* These are the only enumerable fields, so two views over the same source
	* compare equal structurally however far each has been read.
	*/
	chunks = [];
	object;
	sealed = false;
	#ends = [];
	#size = 0;
	#consumed = 0;
	#mode = "root";
	#escape = false;
	#keyStart = 0;
	#keyEscaped = false;
	#key = "";
	#current = null;
	#nestedEnds = [];
	#nestedInString = false;
	#invalidAt;
	#invalidValue = false;
	#entries = /* @__PURE__ */ new Map();
	#order = [];
	#reads = /* @__PURE__ */ new Map();
	/** Whether this view rejects further appends; does not scan text or register reads. */
	get isSealed() {
		return this.sealed;
	}
	/** Whether indexing or a content read found invalid JSON; unread value contents are not validated. */
	get invalid() {
		this.scan();
		return this.#mode === "invalid" || this.#invalidValue;
	}
	/**
	* Retain streamed argument text without scanning or comparing observed answers.
	* @param fragment - the text following every fragment appended before.
	*/
	append(fragment) {
		if (this.sealed) throw new Error("PartialArguments: cannot append to a sealed view");
		if (fragment.length === 0) return;
		this.chunks.push(fragment);
		this.#size += fragment.length;
		this.#ends.push(this.#size);
	}
	/**
	* Reconcile a streamed prefix with authoritative complete text without joining the fragments.
	* @param text - the final argument text, which replaces missing or conflicting deltas.
	* @returns this view sealed with its caches retained when every character matches; otherwise a new sealed view.
	*/
	settle(text) {
		if (this.object !== void 0 || text.length !== this.#size) return PartialArguments.fromText(text);
		let offset = 0;
		for (const chunk of this.chunks) {
			if (!text.startsWith(chunk, offset)) return PartialArguments.fromText(text);
			offset += chunk.length;
		}
		this.chunks = text.length === 0 ? [] : [text];
		this.#ends = text.length === 0 ? [] : [text.length];
		this.sealed = true;
		return this;
	}
	/**
	* Compare observed answers and advance their publication baseline. Unread views remain unscanned.
	* @returns whether any observed answer changed since its first read or the preceding refresh.
	*/
	refresh() {
		if (this.#reads.size === 0) return false;
		this.scan();
		let changed = false;
		let completions = false;
		for (const read of this.#reads.values()) {
			if (read.completion) {
				completions = true;
				continue;
			}
			changed = this.refreshRead(read) || changed;
		}
		if (completions) {
			for (const read of this.#reads.values()) if (read.completion) changed = this.refreshRead(read) || changed;
		}
		if (this.sealed) this.#reads.clear();
		return changed;
	}
	refreshRead(read) {
		const now = read.answer();
		if (Object.is(now, read.last)) return false;
		read.last = now;
		return true;
	}
	/**
	* Check whether no further fields can arrive.
	* @returns whether the outer object closed, indexing failed, or the view is sealed; unread values are not validated.
	*/
	closed() {
		return this.remember("closed", "", () => this.closedNow());
	}
	/**
	* List discovered fields in first-appearance order.
	* @returns top-level keys seen so far, in first-appearance order.
	*/
	keys() {
		return this.remember("keys", "", () => this.keysNow(), (keys) => keys.length);
	}
	/**
	* Check whether a top-level field has appeared.
	* @param key - argument name.
	* @returns whether the field has appeared (a string opened or another value began).
	*/
	has(key) {
		return this.remember("has", key, () => this.hasNow(key));
	}
	/**
	* Check whether a field's closing delimiter has arrived, without validating its contents.
	* @param key - argument name.
	* @returns whether its delimiter arrived and no content reader has reported an error for this value.
	*/
	complete(key) {
		return this.remember("complete", key, () => this.completeNow(key));
	}
	/**
	* Read string length without materializing its text.
	* @param key - argument name.
	* @param options - change granularity for a streaming string.
	* @returns decoded UTF-16 length of the string field so far; undefined when absent or not a string.
	*/
	stringLength(key, options) {
		const step = Math.max(1, Math.floor(options?.step ?? 1));
		const offset = options?.offset ?? 0;
		return this.remember(`length:${step}:${offset}`, key, () => this.lengthNow(key), (length) => length === void 0 ? void 0 : Math.ceil((length + offset) / step));
	}
	/**
	* Check a string against a decoded UTF-16 length limit without materializing it.
	* @param key - argument name.
	* @param maxLength - decoded UTF-16 limit, floored to at least zero.
	* @returns whether the string is longer than the limit; false when absent or not a string.
	*/
	stringExceeds(key, maxLength) {
		const limit = Math.max(0, Math.floor(maxLength));
		return this.remember(`exceeds:${limit}`, key, () => (this.lengthNow(key, limit + 1) ?? 0) > limit);
	}
	/**
	* Read a decoded string, including a streaming prefix.
	* @param key - argument name.
	* @returns the string field's decoded text so far; undefined when absent or not a string.
	*/
	text(key) {
		return this.remember("text", key, () => this.textNow(key));
	}
	/**
	* Read at most the first decoded UTF-16 units of a string.
	* @param key - argument name.
	* @param maxLength - maximum decoded UTF-16 length, floored to at least one.
	* @returns the bounded string prefix; undefined when absent or not a string.
	*/
	textPrefix(key, maxLength) {
		const limit = Math.max(1, Math.floor(maxLength));
		return this.remember(`prefix:${limit}`, key, () => this.textPrefixNow(key, limit));
	}
	/**
	* Read a completed non-string argument.
	* @param key - argument name.
	* @returns the parsed non-string value once it closed; undefined while open, absent, or a string.
	*/
	value(key) {
		return this.remember("value", key, () => this.valueNow(key));
	}
	/** Answer a question and, on a streaming view, remember it for change detection. */
	remember(kind, key, read, comparison) {
		this.scan();
		const result = read();
		if (!this.sealed) {
			const id = `${kind}/${key}`;
			if (!this.#reads.has(id)) this.#reads.set(id, {
				completion: kind === "complete",
				answer: comparison === void 0 ? read : () => comparison(read()),
				last: comparison === void 0 ? result : comparison(result)
			});
		}
		return result;
	}
	closedNow() {
		return this.sealed || this.#mode === "closed" || this.#mode === "invalid";
	}
	keysNow() {
		return this.object === void 0 ? this.#order : Object.keys(this.object);
	}
	hasNow(key) {
		return this.object === void 0 ? this.#entries.has(key) : Object.hasOwn(this.object, key);
	}
	completeNow(key) {
		if (this.object !== void 0) return Object.hasOwn(this.object, key);
		const entry = this.#entries.get(key);
		return entry !== void 0 && entry.end >= 0 && (entry.kind === "string" ? entry.invalidAt === void 0 : !entry.invalid);
	}
	lengthNow(key, limit = Number.POSITIVE_INFINITY) {
		if (this.object !== void 0) {
			const field = Object.hasOwn(this.object, key) ? this.object[key] : void 0;
			return typeof field === "string" ? field.length : void 0;
		}
		const entry = this.#entries.get(key);
		if (entry?.kind !== "string") return void 0;
		if (entry.text !== void 0 && entry.text.at === entry.end) return entry.text.length;
		const read = entry.length ??= {
			at: entry.start,
			length: 0,
			text: ""
		};
		this.readString(entry, read, limit, false);
		return read.length;
	}
	textNow(key) {
		if (this.object !== void 0) {
			const field = Object.hasOwn(this.object, key) ? this.object[key] : void 0;
			return typeof field === "string" ? field : void 0;
		}
		const entry = this.#entries.get(key);
		if (entry?.kind !== "string") return void 0;
		if (entry.text === void 0 && entry.end >= 0 && entry.needsDecoding && entry.invalidAt === void 0) {
			let text;
			try {
				text = JSON.parse(`"${this.slice(entry.start, entry.end)}"`);
			} catch (_error) {}
			if (text !== void 0) entry.text = {
				at: entry.end,
				length: text.length,
				text
			};
		}
		const read = entry.text ??= {
			at: entry.start,
			length: 0,
			text: ""
		};
		this.readString(entry, read, Number.POSITIVE_INFINITY, true);
		return read.text;
	}
	textPrefixNow(key, maxLength) {
		if (this.object !== void 0) {
			const field = Object.hasOwn(this.object, key) ? this.object[key] : void 0;
			return typeof field === "string" ? field.slice(0, maxLength) : void 0;
		}
		const entry = this.#entries.get(key);
		if (entry?.kind !== "string") return void 0;
		const prefixes = entry.prefixes ??= /* @__PURE__ */ new Map();
		let read = prefixes.get(maxLength);
		if (read === void 0) {
			read = {
				at: entry.start,
				length: 0,
				text: ""
			};
			prefixes.set(maxLength, read);
		}
		this.readString(entry, read, maxLength, true);
		return read.text;
	}
	valueNow(key) {
		if (this.object !== void 0) {
			if (!Object.hasOwn(this.object, key)) return void 0;
			const field = this.object[key];
			return typeof field === "string" ? void 0 : field;
		}
		const entry = this.#entries.get(key);
		if (entry?.kind !== "value" || entry.end < 0 || entry.invalid) return void 0;
		if (entry.parsed === void 0) try {
			entry.parsed = JSON.parse(this.slice(entry.start, entry.end));
		} catch (_error) {
			entry.invalid = true;
			this.#invalidValue = true;
		}
		return entry.parsed;
	}
	chunkAt(at) {
		let low = 0;
		let high = this.#ends.length;
		while (low < high) {
			const mid = low + high >>> 1;
			if (this.#ends[mid] <= at) low = mid + 1;
			else high = mid;
		}
		return low;
	}
	/** Materialize only a requested range, never the cumulative source. */
	slice(start, end) {
		if (start >= end) return "";
		const first = this.chunkAt(start);
		const last = this.chunkAt(end - 1);
		const base = first === 0 ? 0 : this.#ends[first - 1];
		if (first === last) return this.chunks[first].slice(start - base, end - base);
		const parts = [this.chunks[first].slice(start - base)];
		for (let i = first + 1; i < last; i++) parts.push(this.chunks[i]);
		parts.push(this.chunks[last].slice(0, end - this.#ends[last - 1]));
		return parts.join("");
	}
	readString(entry, read, limit, materialize) {
		const end = Math.min(entry.end < 0 ? this.#consumed : entry.end, entry.invalidAt ?? Number.POSITIVE_INFINITY, this.#invalidAt ?? Number.POSITIVE_INFINITY);
		if (!entry.needsDecoding) {
			const length = Math.min(end - read.at, limit - read.length);
			if (length <= 0) return;
			if (materialize) read.text += this.slice(read.at, read.at + length);
			read.at += length;
			read.length += length;
			return;
		}
		let chunkIndex = this.chunkAt(read.at);
		while (read.at < end && read.length < limit) {
			const base = chunkIndex === 0 ? 0 : this.#ends[chunkIndex - 1];
			const chunk = this.chunks[chunkIndex];
			const remaining = chunk.slice(read.at - base, Math.min(chunk.length, end - base));
			const boundary = remaining.search(CONTENT_ESCAPE);
			const length = Math.min(boundary < 0 ? remaining.length : boundary, limit - read.length);
			if (length > 0) {
				if (materialize) read.text += remaining.slice(0, length);
				read.at += length;
				read.length += length;
				if (read.at === base + chunk.length) chunkIndex++;
				continue;
			}
			const type = remaining.length > 1 ? remaining[1] : read.at + 1 < end ? this.chunks[chunkIndex + 1][0] : void 0;
			let decoded;
			let width = 2;
			if (remaining[0] === "\\" && type === void 0 && entry.end < 0) return;
			if (remaining[0] === "\\" && type === "u") {
				const hex = this.slice(read.at + 2, Math.min(end, read.at + 6));
				let valid = true;
				for (let i = 0; i < hex.length; i++) if (!isHex(hex[i])) valid = false;
				if (valid) {
					if (hex.length < 4 && entry.end < 0) return;
					if (hex.length === 4) decoded = String.fromCharCode(Number.parseInt(hex, 16));
				}
				width = 6;
			} else if (remaining[0] === "\\" && type !== void 0) decoded = SIMPLE_ESCAPES[type];
			if (decoded === void 0) {
				entry.invalidAt = read.at;
				this.#invalidValue = true;
				return;
			}
			if (materialize) read.text += decoded;
			read.length++;
			read.at += width;
			while (chunkIndex < this.chunks.length && read.at >= this.#ends[chunkIndex]) chunkIndex++;
		}
	}
	/** Locate new field ranges without decoding or parsing their contents. */
	scan() {
		if (this.object !== void 0 || this.#consumed === this.#size) return;
		for (let i = this.chunkAt(this.#consumed); i < this.chunks.length && this.#invalidAt === void 0; i++) {
			const pending = this.chunks[i];
			const base = i === 0 ? 0 : this.#ends[i - 1];
			for (let index = this.#consumed - base; index < pending.length && this.#mode !== "invalid"; index++) {
				if (this.#mode === "string" || this.#mode === "nested" && this.#nestedInString) {
					const end = this.stringBoundary(pending, index);
					this.#consumed += end - index;
					index = end;
					if (index === pending.length) break;
				}
				this.step(pending[index], this.#consumed);
				this.#consumed++;
			}
		}
	}
	/** Only raw quotes and their preceding backslash runs can terminate a string. */
	stringBoundary(fragment, start) {
		let at = start;
		while (true) {
			const quote = fragment.indexOf("\"", at);
			const end = quote < 0 ? fragment.length : quote;
			if (this.#mode === "string") {
				const entry = this.#current;
				if (!entry.needsDecoding && CONTENT_ESCAPE.test(fragment.slice(at, end))) entry.needsDecoding = true;
			}
			let slashStart = end;
			while (slashStart > at && fragment[slashStart - 1] === "\\") slashStart--;
			const escaped = (end - slashStart) % 2 === 1 !== (slashStart === at && this.#escape);
			this.#escape = quote < 0 && escaped;
			if (quote < 0 || !escaped) return end;
			at = quote + 1;
		}
	}
	step(c, at) {
		switch (this.#mode) {
			case "root":
				if (isWhitespace(c)) return;
				if (c === "{") {
					this.#mode = "key-or-end";
					return;
				}
				this.fail();
				return;
			case "key-or-end":
				if (isWhitespace(c)) return;
				if (c === "}") {
					this.#mode = "closed";
					return;
				}
				if (c === "\"") {
					this.beginKey(at);
					return;
				}
				this.fail();
				return;
			case "key-only":
				if (isWhitespace(c)) return;
				if (c === "\"") {
					this.beginKey(at);
					return;
				}
				this.fail();
				return;
			case "key":
				this.stepKey(c, at);
				return;
			case "colon":
				if (isWhitespace(c)) return;
				if (c === ":") {
					this.#mode = "value";
					return;
				}
				this.fail();
				return;
			case "value":
				this.beginValue(c, at);
				return;
			case "string": {
				const entry = this.#current;
				entry.end = at;
				this.#current = null;
				this.#mode = "comma-or-end";
				return;
			}
			case "scalar":
				this.stepScalar(c, at);
				return;
			case "nested":
				this.stepNested(c, at);
				return;
			case "comma-or-end":
				if (isWhitespace(c)) return;
				if (c === ",") {
					this.#mode = "key-only";
					return;
				}
				if (c === "}") {
					this.#mode = "closed";
					return;
				}
				this.fail();
				return;
			case "closed":
				if (isWhitespace(c)) return;
				this.fail();
				return;
			/* v8 ignore next 2 -- scan() stops stepping once the view is invalid. */
			case "invalid": return;
			/* v8 ignore next 2 -- Every scanner mode has a handler above. */
			default: assertNever(this.#mode);
		}
	}
	fail() {
		this.#invalidAt = this.#consumed;
		this.#mode = "invalid";
		this.#current = null;
	}
	beginKey(at) {
		this.#mode = "key";
		this.#keyStart = at + 1;
		this.#keyEscaped = false;
		this.#escape = false;
	}
	stepKey(c, at) {
		if (c < " ") {
			this.fail();
			return;
		}
		if (this.#escape) {
			this.#escape = false;
			return;
		}
		if (c === "\\") {
			this.#escape = true;
			this.#keyEscaped = true;
			return;
		}
		if (c !== "\"") return;
		const raw = this.slice(this.#keyStart, at);
		if (this.#keyEscaped) try {
			this.#key = JSON.parse(`"${raw}"`);
		} catch (_error) {
			this.fail();
			return;
		}
		else this.#key = raw;
		this.#mode = "colon";
	}
	open(entry) {
		if (!this.#entries.has(this.#key)) this.#order.push(this.#key);
		this.#entries.set(this.#key, entry);
		this.#current = entry;
	}
	beginValue(c, at) {
		if (isWhitespace(c)) return;
		if (c === "\"") {
			this.open({
				kind: "string",
				start: at + 1,
				end: -1,
				needsDecoding: false,
				invalidAt: void 0,
				length: void 0,
				text: void 0,
				prefixes: void 0
			});
			this.#escape = false;
			this.#mode = "string";
			return;
		}
		if (c === "}" || c === "," || c === ":" || c === "]") {
			this.fail();
			return;
		}
		this.open({
			kind: "value",
			start: at,
			end: -1,
			parsed: void 0,
			invalid: false
		});
		if (c === "{" || c === "[") {
			this.#mode = "nested";
			this.#nestedEnds = [c === "{" ? "}" : "]"];
			this.#nestedInString = false;
			this.#escape = false;
			return;
		}
		this.#mode = "scalar";
	}
	stepScalar(c, at) {
		if (c !== "," && c !== "}" && !isWhitespace(c)) return;
		this.closeValue(at);
		this.#mode = c === "," ? "key-only" : c === "}" ? "closed" : "comma-or-end";
	}
	stepNested(c, at) {
		if (this.#nestedInString) {
			this.#nestedInString = false;
			return;
		}
		if (c === "\"") {
			this.#nestedInString = true;
			return;
		}
		if (c === "{" || c === "[") {
			this.#nestedEnds.push(c === "{" ? "}" : "]");
			return;
		}
		if (c === "}" || c === "]") {
			if (this.#nestedEnds.pop() !== c) {
				this.fail();
				return;
			}
			if (this.#nestedEnds.length === 0) {
				this.closeValue(at + 1);
				this.#mode = "comma-or-end";
			}
		}
	}
	closeValue(end) {
		const entry = this.#current;
		entry.end = end;
		this.#current = null;
	}
};
//#endregion

;

;
// SPDX-License-Identifier: GPL-3.0-only
// The native staged form addresses flat field names. Keep nested profile operations
// on their individual paths so a save cannot replace an unrelated sibling.
function configFormScope(scope, fields) {
  const paths = new Map(fields.map(f => [f.key, f.key.split('.')]))
  const project = values => {
    if (values === undefined) return undefined
    const result = {}
    for (const [key, path] of paths) {
      let node = values
      for (const part of path) node = node && typeof node === 'object' && Object.hasOwn(node, part) ? node[part] : undefined
      if (node !== undefined) result[key] = node
    }
    return result
  }
  return {
    subscribe: listener => scope.subscribe(listener),
    getSnapshot() {
      const snapshot = scope.getSnapshot()
      const value = project(snapshot.value), user = project(snapshot.user)
      // Some optional sections normalize an explicit null to a missing effective value.
      for (const [key, entry] of Object.entries(user ?? {}))
        if (value && value[key] === undefined && entry === null) value[key] = null
      return { ...snapshot, value, base: project(snapshot.base), user }
    },
    mutate(ops, revision) {
      // Apply whole-section edits first so an explicitly edited child wins in the same save.
      const changes = ops.map(op => ({ ...op, path: paths.get(op.path[0]) }))
      return scope.mutate(changes.sort((a, b) => a.path.length - b.path.length), revision)
    },
  }
}

function fieldSpec(field) {
  return {
    field: field.key,
    format(value) {
      if (value === undefined) return ''
      return field.type === 'json' ? JSON.stringify(value, null, 2) : String(value)
    },
    parse(text) {
      if (!text.trim()) return { kind: 'clear' }
      let value = text.trim()
      if (field.type === 'json') {
        try { value = JSON.parse(text) } catch { return undefined }
      } else if (field.type === 'boolean') {
        if (!['true', 'false'].includes(value)) return undefined
        value = value === 'true'
      } else if (field.type === 'integer' || field.type === 'number') {
        if (field.nullable && value === 'null') value = null
        else {
          value = Number(value)
          if (!Number.isFinite(value) || (field.type === 'integer' && !Number.isSafeInteger(value))) return undefined
          if (field.min !== undefined && value < field.min || field.max !== undefined && value > field.max) return undefined
        }
      } else if (field.choices && !field.choices.includes(value)) return undefined
      else if (field.type === 'multiline') value = text
      return { kind: 'set', value }
    },
  }
}

function installConfigCard(ctx, React, primitives, options) {
  const { SettingsForm, SettingsFormModel, Button } = primitives ?? {}
  if (!ctx.inject || !SettingsFormModel) return
  const { id, title, en, description, groups, order } = options
  ctx.inject(['configForms', 'locale'], scoped => {
    const h = React.createElement, locale = 'settings.' + id
    scoped.effect(() => scoped.locale.register(locale, { zh: { title }, en: { title: en } }))
    const fields = groups.flatMap(group => group.fields)
    const form = new SettingsFormModel(configFormScope(scoped.configForms.get(id), fields), fields.map(fieldSpec))
    const store = form.bind(() => ({ ...form.shell(), fields: Object.fromEntries(fields.map(f => [f.key, form.field(f.key)])) }))
    scoped.effect(() => () => form.dispose())
    function Card(props) {
      const state = props.usePluginConfig(snapshot => snapshot)
      if (props.view === 'summary') return description
      function control(field) {
        const { text, invalid, overridden } = state.fields[field.key]
        const inputId = id + '-' + field.key
        const common = { id: inputId, value: text, disabled: !state.writable, 'aria-invalid': invalid,
          onChange: event => props.edit(field.key, event.target.value),
          style: { width: '100%', boxSizing: 'border-box', color: 'inherit', background: 'var(--uf-bg, var(--dsw-alias-bg-base, transparent))',
            border: '1px solid var(--uf-border-strong, var(--dsw-alias-border-primary, #8888))', borderRadius: 'var(--uf-radius-sm, 6px)', padding: 8 } }
        const choices = field.choices ?? (field.type === 'boolean' ? ['true', 'false'] : null)
        const input = choices ? h('select', common,
          h('option', { value: '' }, '沿用默认'),
          ...choices.map((value, i) => h('option', { key: value, value }, field.labels?.[i] ?? ({ true: '开启', false: '关闭' }[value] ?? value))))
          : ['json', 'multiline'].includes(field.type) ? h('textarea', { ...common, rows: 4, spellCheck: false })
          : h('input', { ...common, type: 'text', inputMode: field.type === 'integer' && !field.nullable ? 'numeric' : undefined })
        return h('div', { key: field.key, style: { margin: '12px 0' } },
          h('div', { style: { display: 'flex', alignItems: 'baseline', gap: 8, flexWrap: 'wrap' } },
            h('label', { htmlFor: inputId }, field.label),
            h('small', { style: { opacity: 0.7, overflowWrap: 'anywhere' } }, field.key),
            overridden && h(Button, { size: 'small', variant: 'ghost', disabled: !state.writable, onClick: () => props.resetField(field.key) }, '恢复默认')),
          input, field.hint && h('small', null, field.hint), invalid && h('p', { role: 'alert' }, '请检查输入格式。'))
      }
      return h(SettingsForm, { state, onSave: props.save, onDiscard: props.discard,
        labels: { unavailable: '插件尚未加载。', readOnly: '当前部署只读。', saveFailed: '保存失败，请检查配置组合或重新加载最新设置。',
          save: '保存', saving: '保存中…' } }, h('p', null, description), ...groups.map((group, i) =>
          h('details', { key: group.title, open: i === 0 ? true : undefined, style: { margin: '12px 0' } },
            h('summary', { style: { cursor: 'pointer', fontWeight: 600 } }, group.title), ...group.fields.map(control))))
    }
    scoped.effect(() => scoped.configForms.whileServed([id], () => scoped.slots.inject('plugins.item', () => scoped.slots.register({
      name: 'plugins.item', id, order, label: () => scoped.locale.bind(locale)('title'), locale,
      inject: () => ({ hooks: { pluginConfig: store }, ...form.actions() }),
    }, Card))))
  })
}

function configField(key, label, type = 'text', options = {}) {
  return { key, label, type, ...options }
}
const unitLimitFields = [
  configField('workflowLimits.maxUnits', '全图单元总数（含根）', 'integer', { min: 1 }),
  configField('workflowLimits.maxDepth', '递归深度', 'integer', { min: 0 }),
  configField('workflowLimits.preloadBytes', '预装上下文合计字节数', 'integer', { min: 0 }),
  configField('workflowLimits.dynamicMaterialBytes', '动态材料转摘要的字节数', 'integer', { min: 0 }),
]

;
// SPDX-License-Identifier: GPL-3.0-only
// Shared by the Host registration and the browser client bundle.

function detectClientRpcMode(ctx) {
  const typert = ctx?.get?.('typert') ?? ctx?.typert
  if (typert) return typert.resources ? 'resource' : 'lookup'
  if (typeof __UNITFLOW_RPC_MODE__ !== 'undefined' && (__UNITFLOW_RPC_MODE__ === 'resource' || __UNITFLOW_RPC_MODE__ === 'lookup')) {
    return __UNITFLOW_RPC_MODE__
  }
  return 'resource'
}

function callStatus(api, sessionId, signal, mode = 'resource') {
  if (!api?.status) return Promise.resolve(null)
  return mode === 'lookup' ? api.status(sessionId, signal) : api.status({ sessionId }, signal)
}

function callControl(api, request, signal, mode = 'resource') {
  if (!api?.control) return Promise.resolve(null)
  return mode === 'lookup' ? api.control(request.sessionId, request, signal) : api.control(request, signal)
}

function createRemoteContribution(z, mode = 'resource') {
  const packageName = 'dsh-unitflow'
  const serviceName = 'unitFlowPanel'
  const id = z.string().min(1).max(128)
  const input = z.object({ sessionId: id }).strict()
  const controlInput = z.object({ sessionId: id, workflowId: id, action: z.enum(['pause', 'resume']) }).strict()
  const offset = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER)
  const outputInput = z.object({ sessionId: id, workflowId: id, cursor: offset.optional(), before: offset.optional() }).strict()
  const bodyInput = z.object({ sessionId: id, workflowId: id, itemId: z.string().uuid(), offset: offset.optional() }).strict()
  const outputPage = z.object({
    sessionId: id, workflowId: id, cursor: offset, more: z.boolean(), older: z.boolean(), warning: z.string().nullable(),
    items: z.array(z.object({
      id: z.string().uuid(), sequence: offset, revision: offset, at: z.string(), updatedAt: z.string(),
      stage: z.string().max(128), step: offset, taskId: id.nullable(), taskLabel: z.string().max(512).nullable().optional(), sessionId: id.nullable(),
      kind: z.enum(['model', 'reasoning', 'message', 'tool_input', 'tool']), title: z.string().max(256),
      state: z.enum(['running', 'complete', 'interrupted', 'error']), bytes: offset,
      preview: z.string().max(9000), previewOffset: offset,
    }).strict()).max(40),
  }).strict()
  const outputBody = z.object({
    sessionId: id, workflowId: id, itemId: z.string().uuid(), text: z.string().max(32772),
    offset, nextOffset: offset, totalBytes: offset,
  }).strict()
  const execution = z.object({
    workflowId: id, state: z.enum(['running', 'pausing', 'paused', 'interrupted', 'waiting', 'complete', 'idle', 'blocked']),
    phase: z.string().max(128), reason: z.string().max(512).nullable(),
    pauseKind: z.enum(['normal', 'unexpected']).nullable(),
    canPause: z.boolean(), canResume: z.boolean(),
    activity: z.object({
      stage: z.string().max(128), kind: z.enum(['model', 'tool', 'result', 'boundary']),
      sessionId: id.nullable(), step: z.number().int().nonnegative(), tool: z.string().max(128).nullable(),
      taskId: id.optional(), taskLabel: z.string().min(1).max(512).optional(),
      at: z.string().max(64),
    }).strict().nullable(),
  }).strict()
  const node = z.object({
    id, label: z.string().min(1), kind: z.enum(['unit', 'container', 'leaf']), mode: z.enum(['direct', 'planned']).optional(),
    parent: id.nullable(),
    status: z.enum(['COMPLETE', 'CONTAINER_INCOMPLETE', 'ACTIVE', 'INACTIVE', 'INCOMPLETE', 'PENDING', 'SKIPPED']),
    terminal: id.optional(), isTerminal: z.literal(true).optional(), acceptance: z.string().min(1).optional(),
    gate: z.enum(['GROUP_REVIEW', 'PLAN_REVIEW', 'GRAPH_UPDATE', 'GRAPH_AUDIT', 'PAUSE_REVIEW', 'WAITING_USER', 'BLOCKAGE']).nullable().optional(),
    ruleState: z.enum(['READY', 'WAITING', 'ACTIVE', 'PASS', 'FAILED', 'BLOCK']).optional(),
    ruleText: z.array(z.string()).optional(),
    blocked: z.literal(true).optional(),
    disposition: z.enum(['COMPLETED', 'SKIPPED_NOT_RUN', 'UNSATISFIED', 'FAILED']).optional(),
    branchState: z.enum(['SELECTED', 'WAITING', 'NOT_SELECTED']).optional(),
    selectedBranch: z.object({
      outcome: z.enum(['complete', 'incomplete', 'blocked']), case: z.string().min(1).optional(), targetId: id.optional(),
    }).strict().optional(),
  }).strict()
  const edge = z.discriminatedUnion('kind', [
    z.object({ from: id, to: id, kind: z.literal('rule'), reference: z.enum(['PENDING', 'MATCH', 'MISS', 'MIXED']).optional() }).strict(),
    z.object({ from: id, to: id, kind: z.literal('prerequisite') }).strict(),
    z.object({ from: id, to: id, kind: z.literal('route'), outcome: z.enum(['complete', 'incomplete', 'blocked']) }).strict(),
    z.object({ from: id, to: id, kind: z.literal('case'), case: z.string().min(1) }).strict(),
  ])
  const choice = z.object({ id, choice: z.number().int().min(0) }).strict()
  const graph = z.object({
    hierarchy: z.object({
      version: z.number().int().min(1).max(2),
      maxGroupDepth: z.number().int().positive().optional(),
      maxDepth: z.number().int().nonnegative().optional(),
      focusScopeId: id,
      complete: z.boolean(),
      pending: z.object({ kind: z.enum(['GROUP_REVIEW', 'PLAN_REVIEW']), scopeId: id, subjectId: id }).strict().nullable(),
    }).strict().refine(value => value.version === 2 ? value.maxDepth !== undefined || value.maxGroupDepth !== undefined : value.maxGroupDepth !== undefined).optional(),
    revision: z.number().int().min(1), title: z.string().min(1),
    nodes: z.array(node).min(1), edges: z.array(edge),
    active: z.object({ nodeId: id, recoveryRequired: z.boolean() }).strict().nullable(),
    pending: z.object({ operation: z.string().min(1), qualification: z.string().min(1) }).strict().nullable(),
    legalNext: z.array(choice), skipChoices: z.array(choice),
  }).strict()
  const output = z.discriminatedUnion('status', [
    z.object({ sessionId: id, status: z.literal('ready'), graph, execution: execution.nullable().optional() }).strict(),
    z.object({ sessionId: id, status: z.literal('empty'), graph: z.null(), execution: execution.nullable().optional() }).strict(),
    z.object({ sessionId: id, status: z.literal('unavailable'), graph: z.null(), execution: execution.nullable().optional() }).strict(),
  ])
  const codec = (key, schema) => ({ mode: 'strict', typeSymbol: `${packageName}#${key}`, create: () => schema })
  const sessionLookup = {
    name: 'session', wire: 'sessionId', source: 'lookup', lookup: 'session',
    codec: { mode: 'strict', typeSymbol: '@deepseek-ai/dsh-session/types#SessionId', create: () => id },
  }
  const isLookup = mode === 'lookup'
  return {
    package: packageName,
    descriptors: [{
      id: `${packageName}#transactionGraphView/status`,
      service: serviceName, namespace: 'transactionGraphView', method: 'status', invocation: { kind: 'direct' },
      parameters: isLookup
        ? [sessionLookup]
        : [{
            name: 'request', wire: 'request', source: 'json',
            codec: codec('TransactionGraphStatusRequest', input),
            strictCodec: codec('TransactionGraphStatusStrictRequest', input),
          }],
      cancellation: { parameter: 'signal' },
      result: codec('TransactionGraphStatusResult', output),
    }, {
      id: `${packageName}#transactionGraphView/control`,
      service: serviceName, namespace: 'transactionGraphView', method: 'control', invocation: { kind: 'direct' },
      parameters: [
        ...(isLookup ? [sessionLookup] : []),
        {
          name: 'request', wire: 'request', source: 'json',
          codec: codec('TransactionGraphControlRequest', controlInput),
          strictCodec: codec('TransactionGraphControlStrictRequest', controlInput),
        },
      ],
      cancellation: { parameter: 'signal' },
      result: codec('TransactionGraphControlResult', output),
    }, ...[['output', outputInput, outputPage], ['outputBody', bodyInput, outputBody]].map(([method, reqSchema, resSchema]) => ({
      id: `${packageName}#transactionGraphView/${method}`,
      service: serviceName, namespace: 'transactionGraphView', method, invocation: { kind: 'direct' },
      parameters: [
        ...(isLookup ? [sessionLookup] : []),
        {
          name: 'request', wire: 'request', source: 'json',
          codec: codec(`Execution${method}Request`, reqSchema),
          strictCodec: codec(`Execution${method}StrictRequest`, reqSchema),
        },
      ],
      cancellation: { parameter: 'signal' },
      result: codec(`Execution${method}Result`, resSchema),
    }))],
  }
}

;
// SPDX-License-Identifier: GPL-3.0-only
const expandedUnit = node => node?.kind === 'container' || node?.kind === 'unit' && node.mode === 'planned'
const directUnit = node => node?.kind === 'leaf' || node?.kind === 'unit' && node.mode === 'direct'

// Only reduce a prerequisite that is already implied by a chain of leaf
// prerequisites. Entering a conditional task can change branch participation.
function chainEdges(graph) {
  const leaves = new Set(graph.nodes.filter(node => directUnit(node)).map(node => node.id))
  const prerequisites = new Map()
  const conditional = new Set()
  for (const edge of graph.edges) {
    if (edge.kind !== 'prerequisite') {
      conditional.add(edge.to)
      continue
    }
    const sources = prerequisites.get(edge.to) ?? []
    sources.push(edge.from)
    prerequisites.set(edge.to, sources)
  }
  return graph.edges.filter(edge => {
    if (edge.kind !== 'prerequisite' || !leaves.has(edge.from)) return true
    const sources = prerequisites.get(edge.to)
    if (sources.length < 2) return true
    const pending = sources.filter(id => id !== edge.from)
    const seen = new Set()
    while (pending.length) {
      const id = pending.pop()
      if (id === edge.from) return false
      if (!leaves.has(id) || conditional.has(id) || seen.has(id)) continue
      seen.add(id)
      pending.push(...(prerequisites.get(id) ?? []))
    }
    return true
  })
}

// Host supplies legal choices. Presentation only organizes them for display.
function graphPresentation(graph, selectedId) {
  const nodes = new Map(graph.nodes.map(node => [node.id, node]))
  const children = new Map()
  for (const node of graph.nodes) {
    const siblings = children.get(node.parent) ?? []
    siblings.push(node)
    children.set(node.parent, siblings)
  }
  const active = graph.active ? nodes.get(graph.active.nodeId) ?? null : null
  const legal = new Set(graph.legalNext.map(choice => choice.id))
  const selected = nodes.get(selectedId) ?? active ?? nodes.get(graph.hierarchy?.pending?.scopeId) ?? nodes.get(graph.legalNext[0]?.id) ?? children.get(null)?.[0] ?? null
  const entryEdges = chainEdges(graph).filter(edge => edge.to === selected?.id)
  const conditionIds = new Set(entryEdges.map(edge => edge.from))
  const conditions = [...conditionIds].map(id => nodes.get(id)).filter(Boolean)
  const units = graph.hierarchy?.version === 2
  const participants = units ? graph.nodes : graph.nodes.filter(node => directUnit(node))
  const included = participants.filter(node => node.branchState !== 'NOT_SELECTED')
  const count = status => included.filter(node => node.status === status).length
  return {
    nodes, children, active, legal, selected, conditions, entryEdges,
    progress: {
      total: included.length, complete: units ? included.filter(n => n.ruleState === 'PASS').length : count('COMPLETE'),
      incomplete: units ? included.filter(n => n.ruleState === 'FAILED').length : count('INCOMPLETE'),
      skipped: count('SKIPPED'), inactive: count('INACTIVE'), excluded: participants.length - included.length, ready: legal.size,
    },
  }
}

function branchEdgeState(edge, source, target) {
  if (edge.kind === 'rule') {
    const states = { MATCH: 'prerequisiteMet', MISS: 'branchExcluded', MIXED: 'ruleMixed', PENDING: 'edgeWaiting' }
    return states[edge.reference] ?? 'edgeWaiting'
  }
  if (source.branchState === 'NOT_SELECTED' || target.branchState === 'NOT_SELECTED') return 'branchExcluded'
  if (edge.kind === 'prerequisite') {
    if (target.isTerminal && directUnit(target) && ['INCOMPLETE', 'SKIPPED'].includes(source.status)) return 'dispositionReady'
    if (source.status === 'COMPLETE') return 'prerequisiteMet'
    if (source.status === 'INCOMPLETE' || source.status === 'SKIPPED' || source.blocked) return 'blocked'
    return 'edgeWaiting'
  }
  const selected = source.selectedBranch
  if (selected?.targetId === edge.to && (edge.kind === 'route' ? selected.outcome === edge.outcome : selected.case === edge.case))
    return 'branchChosen'
  return selected || source.status === 'SKIPPED' ? 'branchExcluded' : 'edgeWaiting'
}

// Rank by explicit dependencies. Containers stay in the tree unless they
// participate in a dependency. A leaf still shows which container it belongs to.
function branchLayout(graph, scopeId = graph.hierarchy?.focusScopeId, options = {}) {
  if (graph.hierarchy && options.expandedGroups) return groupedLayout(graph, new Set(options.collapsedIds ?? []))
  if (graph.hierarchy && scopeId) {
    const nodes = graph.nodes.filter(node => node.parent === scopeId)
    if (!nodes.length && graph.hierarchy.version === 2) {
      const scope = graph.nodes.find(node => node.id === scopeId)
      if (scope) nodes.push(scope)
    }
    const ids = new Set(nodes.map(node => node.id))
    graph = { ...graph, nodes, edges: graph.edges.filter(edge => ids.has(edge.from) && ids.has(edge.to)) }
  }
  const nodesById = new Map(graph.nodes.map(node => [node.id, node]))
  const edges = chainEdges(graph).filter(edge => nodesById.has(edge.from) && nodesById.has(edge.to))
  const connected = new Set(edges.flatMap(edge => [edge.from, edge.to]))
  const nodes = graph.nodes.filter(node => graph.hierarchy || directUnit(node) || connected.has(node.id))
  const outgoing = new Map(nodes.map(node => [node.id, []]))
  const incoming = new Map(nodes.map(node => [node.id, []]))
  for (const edge of edges) {
    outgoing.get(edge.from).push(edge)
    incoming.get(edge.to).push(edge)
  }
  const incomingCount = new Map(nodes.map(node => [node.id, incoming.get(node.id).length]))
  const rank = new Map(nodes.map(node => [node.id, 0]))
  const queue = nodes.filter(node => incomingCount.get(node.id) === 0).map(node => node.id)
  for (const id of queue) {
    for (const { to: target } of outgoing.get(id)) {
      rank.set(target, Math.max(rank.get(target), rank.get(id) + 1))
      const remaining = incomingCount.get(target) - 1
      incomingCount.set(target, remaining)
      if (remaining === 0) queue.push(target)
    }
  }
  const columnSizes = Array(1 + Math.max(0, ...rank.values())).fill(0)
  for (const column of rank.values()) columnSizes[column]++

  const padding = 30, cardWidth = 232, cardHeight = 112, columnGap = 120, rowGap = 32
  const rows = Math.max(1, ...columnSizes)
  const bodyHeight = rows * (cardHeight + rowGap) - rowGap
  // Keep the selector, card numbers and keyboard order in host order. Columns
  // determine positions on the canvas and may contain otherwise unrelated units.
  const nextRow = columnSizes.map(() => 0)
  const cards = nodes.map((node, index) => {
    const column = rank.get(node.id)
    const row = nextRow[column]++
    return {
      node,
      group: nodesById.get(node.parent)?.parent ? nodesById.get(node.parent).label : null,
      ordinal: index + 1,
      column,
      additionalPrerequisites: 0,
      x: padding + column * (cardWidth + columnGap),
      y: padding + (rows - columnSizes[column]) * (cardHeight + rowGap) / 2 + row * (cardHeight + rowGap),
    }
  })
  const cardById = new Map(cards.map(card => [card.node.id, card]))
  const drawnEdges = new Set(edges)
  for (const [id, group] of outgoing)
    outgoing.set(id, group.filter(edge => drawnEdges.has(edge)).sort((a, b) => cardById.get(a.to).y - cardById.get(b.to).y))
  for (const [id, group] of incoming)
    incoming.set(id, group.filter(edge => drawnEdges.has(edge)).sort((a, b) => cardById.get(a.from).y - cardById.get(b.from).y))
  const portOffset = (group, edge) => (group.indexOf(edge) - (group.length - 1) / 2) * Math.min(13, 52 / group.length)
  const bendOffset = (group, edge) => 12 + 28 * (group.indexOf(edge) + 1) / (group.length + 1)
  const pairKey = edge => JSON.stringify([edge.from, edge.to])
  const parallel = new Map()
  for (const edge of drawnEdges) {
    const pair = pairKey(edge)
    parallel.set(pair, (parallel.get(pair) ?? 0) + 1)
  }
  let laneCount = 0
  const wires = [...drawnEdges].map(edge => {
    const from = cardById.get(edge.from), to = cardById.get(edge.to)
    const exits = outgoing.get(edge.from), entries = incoming.get(edge.to)
    const startX = from.x + cardWidth, endX = to.x - 2
    const startY = from.y + cardHeight / 2 + portOffset(exits, edge)
    const endY = to.y + cardHeight / 2 + portOffset(entries, edge)
    const state = branchEdgeState(edge, from.node, to.node)
    const wire = { edge, from: from.node, to: to.node, state,
      key: JSON.stringify([edge.from, edge.to, edge.kind, edge.outcome ?? edge.case]),
      labelWidth: columnGap - 18,
      showLabel: state === 'dispositionReady' || edge.kind !== 'prerequisite' && (parallel.get(pairKey(edge)) === 1 || state === 'branchChosen') }
    if (to.column - from.column > 1) {
      // Route rank-skipping edges below the cards so they do not cross a task.
      const laneY = padding + bodyHeight + 22 + laneCount++ * 16
      const exitX = startX + bendOffset(exits, edge), entryX = endX - bendOffset(entries, edge)
      return { ...wire, path: `M ${startX} ${startY} H ${exitX} V ${laneY} H ${entryX} V ${endY} H ${endX}`,
        labelX: (startX + endX) / 2, labelY: laneY - 5 }
    }
    return { ...wire, path: `M ${startX} ${startY} C ${startX + 40} ${startY}, ${endX - 40} ${endY}, ${endX} ${endY}`,
      labelX: (startX + endX) / 2, labelY: (startY + endY) / 2 - 7 }
  })
  return {
    cards, wires, cardWidth, cardHeight,
    width: columnSizes.length * (cardWidth + columnGap) - columnGap + 2 * padding,
    height: bodyHeight + 2 * padding + laneCount * 16 + (laneCount ? 12 : 0),
  }
}

// An expanded group is a visual boundary, not a synthetic task/dependency.
// Reuse the ordinary per-scope reduction and states, then place whole groups
// vertically and their leaf workflows horizontally. All coordinates are local
// until the final flattening pass; execution/RPC data is never changed.
function groupedLayout(graph, collapsed) {
  const root = graph.nodes.find(node => node.parent === null)
  const children = new Map()
  for (const node of graph.nodes) {
    const rows = children.get(node.parent) ?? []
    rows.push(node); children.set(node.parent, rows)
  }
  const pad = 24, header = 58, gap = 76
  function scopeLayout(scope, ancestors = new Set()) {
    if (ancestors.has(scope.id)) return { cards: [], groups: [], wires: [], width: 280, height: 80 }
    const seen = new Set(ancestors).add(scope.id)
    const local = branchLayout(graph, scope.id)
    const members = children.get(scope.id) ?? []
    if (!members.some(node => expandedUnit(node))) return {
      ...local, groups: [], cards: local.cards.map(card => ({ ...card,
        group: scope.parent ? scope.label : null, width: local.cardWidth, height: local.cardHeight })),
      wires: local.wires.map(wire => ({ ...wire, scopeId: scope.id, offsetX: 0, offsetY: 0 })),
    }
    const items = local.cards.map(card => {
      const open = expandedUnit(card.node) && !collapsed.has(card.node.id)
      const body = open ? scopeLayout(card.node, seen) : null
      return { ...card, body, width: body ? Math.max(480, body.width) : local.cardWidth,
        height: body ? header + body.height : local.cardHeight }
    })
    const ranks = []
    for (const item of items) (ranks[item.column] ??= []).push(item)
    const rankWidth = rows => rows.reduce((sum, item) => sum + item.width, 0) + Math.max(0, rows.length - 1) * gap
    const width = Math.max(360, ...ranks.map(rankWidth)) + pad * 2
    let cursor = pad
    for (const rows of ranks) {
      let x = (width - rankWidth(rows)) / 2
      for (const item of rows) { item.x = x; item.y = cursor; x += item.width + gap }
      cursor += Math.max(...rows.map(item => item.height)) + gap
    }
    const height = cursor - gap + pad
    const byId = new Map(items.map(item => [item.node.id, item]))
    let lanes = 0
    const wires = local.wires.map(wire => {
      const from = byId.get(wire.edge.from), to = byId.get(wire.edge.to)
      const exits = local.wires.filter(row => row.edge.from === from.node.id)
      const entries = local.wires.filter(row => row.edge.to === to.node.id)
      const offset = rows => (rows.indexOf(wire) - (rows.length - 1) / 2) * Math.min(14, 60 / rows.length)
      const sx = from.x + from.width / 2 + offset(exits), sy = from.y + from.height
      const ex = to.x + to.width / 2 + offset(entries), ey = to.y - 2
      const rowBottom = Math.max(...ranks[from.column].map(item => item.y + item.height))
      const mid = (rowBottom + ey) / 2
      let route = `M ${sx} ${sy} V ${mid} H ${ex} V ${ey}`
      let labelX = (sx + ex) / 2, labelY = mid
      if (to.column - from.column > 1) {
        const lane = width + 16 + lanes++ * 18
        const exitY = rowBottom + 16 + exits.indexOf(wire) / exits.length * 16
        const entryY = ey - 16 - entries.indexOf(wire) / entries.length * 16
        route = `M ${sx} ${sy} V ${exitY} H ${lane} V ${entryY} H ${ex} V ${ey}`
        labelX = lane; labelY = (exitY + entryY) / 2
      }
      return { ...wire, path: route, labelX, labelY, labelWidth: 100, scopeId: scope.id, offsetX: 0, offsetY: 0 }
    })
    const cards = [], groups = []
    for (const { body, ...item } of items) {
      if (!body) { cards.push(item); continue }
      const dx = item.x + (item.width - body.width) / 2, dy = item.y + header
      groups.push({ ...item, taskCount: descendants(item.node.id).filter(node => directUnit(node)).length })
      cards.push(...body.cards.map(card => ({ ...card, x: card.x + dx, y: card.y + dy })))
      groups.push(...body.groups.map(group => ({ ...group, x: group.x + dx, y: group.y + dy })))
      wires.push(...body.wires.map(wire => ({ ...wire, offsetX: wire.offsetX + dx, offsetY: wire.offsetY + dy })))
    }
    return { cards, groups, wires, width: width + (lanes ? lanes * 18 + 62 : 0), height,
      cardWidth: local.cardWidth, cardHeight: local.cardHeight }
  }
  function descendants(id, seen = new Set()) {
    if (seen.has(id)) return []
    seen.add(id)
    return (children.get(id) ?? []).flatMap(node => [node, ...(expandedUnit(node) ? descendants(node.id, seen) : [])])
  }
  return root ? scopeLayout(root) : branchLayout({ ...graph, hierarchy: undefined })
}

;
// SPDX-License-Identifier: GPL-3.0-only
const graphToolNames = {
  transaction_graph_read: ['读取事务图', 'Read transaction graph'],
  transaction_graph_create: ['创建事务图', 'Create transaction graph'],
  transaction_graph_begin: ['开始事务', 'Begin transaction'],
  transaction_graph_finish: ['结束事务', 'Finish transaction'],
  transaction_graph_skip: ['跳过事务', 'Skip transaction'],
}

function resultText(block) {
  const parts = block.content.map(part => part.type === 'text' ? part.text : JSON.stringify(part, null, 2))
  if (!parts.length && block.error) return block.error.message || [block.error.name, block.error.code].filter(Boolean).join(': ')
  return parts.join('\n')
}

function argumentPreview(raw) {
  if (!raw) return {}
  try {
    const parsed = JSON.parse(raw)
    const first = parsed && typeof parsed === 'object' && Object.values(parsed).find(value => typeof value === 'string' && value)
    return { parsed, summary: first || raw }
  } catch {
    return { summary: raw }
  }
}

// Both captured Direct calls and native calls arrive through the DSH toolview slot.
function createWorkflowToolDisplay(React, primitives) {
  const translations = new Map()
  const label = toolId => translations.get(toolId)?.(toolId) ?? toolId
  const h = React.createElement
  function ToolView({ toolName, phase, block, useDisclosure, inspect, t }) {
    const { expanded, toggle } = useDisclosure()
    const settled = phase === 'result'
    let state = phase === 'start' ? 'running' : 'preparing'
    if (settled) state = block.error?.code === 'interrupted' ? 'stopped' : block.isError ? 'error' : 'ok'
    const args = settled ? block.call?.argsRaw : block.argsRaw
    const preview = React.useMemo(() => argumentPreview(args), [args])
    const open = expanded && phase !== 'preparing'
    const output = React.useMemo(() => settled && (open || state === 'error') ? resultText(block) : '', [block, open, settled, state])
    const description = block.args?.text('description') || preview.summary || (phase !== 'preparing' && block.callId)
    const summary = String((state === 'error' && output) || description || '').split('\n', 1)[0]
    const code = (value, lang) => h(primitives.CodeBlock, { code: value, lang, copyLabel: t('copy'), copiedLabel: t('copied'), wrap: true })
    const status = { preparing: 'row.preparing', running: 'row.running', error: 'row.failed', stopped: 'row.stopped' }[state]
    return h('div', { 'data-tool': toolName, 'data-state': state, 'data-variant': 'others' },
      h(primitives.DisclosureRow, {
        title: label(toolName), open, onToggle: toggle, expandable: phase !== 'preparing', expandOnRowClick: true,
        keepContentWhenOpen: true,
        running: !settled, icon: h(primitives.IconSparkleRegular, { size: 14 }),
        collapsedContent: h('span', { style: { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } },
          [status && t(status), summary].filter(Boolean).join(' · ')),
      }, open && h('div', { style: { paddingInlineStart: 20 } },
        h('div', { style: { display: 'flex', alignItems: 'baseline', gap: 8 } },
          h('code', { translate: 'no', dir: 'ltr', style: { userSelect: 'all', overflowWrap: 'anywhere' } }, toolName),
          h('button', { type: 'button', onClick: () => primitives.writeClipboard(toolName), 'aria-label': t('copy') + ' ' + toolName }, t('copy'))),
        args && h('div', null, t('row.input'), code(preview.parsed === undefined ? args : JSON.stringify(preview.parsed, null, 2), 'json')),
        output && h('div', null, t('row.output'), code(output, 'text')),
        inspect && h('button', { type: 'button', onClick: inspect }, t('row.inspect')))))
  }
  return {
    label,
    register(ctx, namespace, names) {
      const ids = Object.keys(names)
      const zh = {}, en = {}
      for (const id of ids) [zh[id], en[id]] = names[id]
      ctx.effect(() => {
        const unregister = ctx.locale.register(namespace, { zh, en })
        const translate = ctx.locale.bind(namespace)
        for (const id of ids) translations.set(id, translate)
        return () => {
          for (const id of ids) if (translations.get(id) === translate) translations.delete(id)
          unregister()
        }
      })
      ctx.slots.inject('tool.call.toolview', function* () {
        // A specialized view at the DSH default priority (0) takes precedence.
        for (const key of ids)
          yield ctx.slots.register({ name: 'tool.call.toolview', key, locale: 'conversation', priority: 100 }, ToolView)
      })
    },
  }
}

;
// SPDX-License-Identifier: GPL-3.0-only
;
;
;
// Loaded in the existing DSH browser seat, without a separate React root.
function createClientPlugin(React, z, createRemoteContribution, graphPresentation, branchLayout, primitives, options = {}) {
  const { createElement: h, useEffect, useId, useMemo, useRef, useState } = React
  const toolDisplay = options.toolDisplay ?? createWorkflowToolDisplay(React, primitives)
  const registerToolDisplay = options.registerToolDisplay !== false
  const locale = {
    zh: {
      title: '事务图', progress: '任务成功 {done}/{total}', unitProgress: '单元通过 {done}/{total}', active: '当前事务', ready: '可开始', noReady: '暂无可开始事务',
      retry: '刷新', loading: '正在读取事务图…', unavailable: '暂时无法读取事务图', stale: '显示上次读取的状态', recovering: '当前事务等待恢复对账',
      pending: '状态更新待对账', waiting: '暂时没有可执行步骤，等待当前状态核对',
      tree: '事务层级', details: '事务关系', incoming: '进入条件：', conditionSeparator: '：',
      noEdges: '无进入条件',
      rulePass: '通过', ruleWait: '等待前序任务', complete: '完成', inProgress: '执行中', pendingNode: '待执行', inactive: '分支尚未激活', incomplete: '未完成',
      branchWaiting: '等待分支选择', branchExcluded: '未选分支', branchChosen: '已选路径', graphComplete: '选中路径已完成',
      skipped: '跳过，未执行', failed: '失败', blocked: '受阻', unsatisfied: '未满足', grouped: '组内尚有未完成',
      fullscreen: '全屏', exitFullscreen: '退出全屏', branchGraph: '事务分支图',
      prerequisiteMet: '前置已满足', edgeWaiting: '等待条件', ruleMixed: '部分条件命中',
      additionalPrerequisites: '另有 {count} 项前置',
      scopeLevel: '当前层', enterGroup: '进入分组', parentGroup: '返回上层', terminal: '终点', groupReview: '组级终审', scopeReview: '本层计划复查', dispositionReady: '处置报告已提交', group_audit: '组级终审', unit_planner: '单元规划', unit_rebaseline: '单元重基线', unit_plan_audit: '规划审计', unit_audit: '单元终审', scope_plan: '本层计划复查', scope_update: '本层蓝图更新', scope_audit: '修改审计', scope_blockage: '分层阻塞处理', scope_pause: '中断审核', task_reporter: '任务报告',
      expandedView: '展开分组', levelView: '逐层查看', graphView: '显示方式', collapseGroup: '折叠 {name}', expandGroup: '展开 {name}', focusGroup: '聚焦 {name}', expandAll: '全部展开', collapseAll: '折叠分组', groupTasks: '{count} 个任务', groupFlow: '组间关系从上到下 · 组内任务从左到右',
      fitGraph: '全图', actualSize: '100%', zoomIn: '放大', zoomOut: '缩小', zoomLevel: '缩放比例', locateTask: '定位任务',
      locateHelp: '以原始大小查看所选任务；未选择时定位当前任务', findTask: '查找任务', selectTask: '选择任务…',
      canvasCount: '{nodes} 个节点 · {edges} 条关系', selectedTask: '所选任务', entryCount: '{count} 项进入条件', unitCard: '单元', taskCard: '任务', groupCard: '分组',
      ruleCondition:'前序判定', requires: '前置完成后', result_work: '成果返工', anyOutcome: '任一匹配即可', onBlocked: '组终审受阻时', onComplete: '完成时', onIncomplete: '未完成时', onCase: '分支 {value}',
      totalIncomplete: '{count} 项未完成', totalSkipped: '{count} 项跳过', totalInactive: '{count} 项分支未激活',
      totalExcluded: '{count} 项属于未选分支',
      revision: '版本 {revision}',
      pause: '暂停', resume: '继续', pausing: '正在暂停：当前步骤结束后不再请求模型',
      paused: '已正常暂停', interrupted: '执行中断，可从保存状态接续', running: '后台运行中',
      controlFailed: '操作未确认，请刷新后重试', planning: '正在准备任务图',
      requestStep: '模型请求 · 第 {step} 步', toolStep: '工具执行 · {tool}', resultStep: '已收到步骤结果',
      pauseHelp: '完成当前请求和工具步骤后暂停，不再发送下一次模型请求。',
      resumeHelp: '正常暂停继续下一步；意外中断根据保存的请求与工具记录恢复。',
      workflowWaiting: '等待用户选择或原生 Plan 模式解除', workflowComplete: '任务图流程已结束',
      workflowBlocked: '需要核对保存状态', workflowIdle: '流程待继续',
      PREPLANNING: '预规划', EXECUTING: '单元执行', result_check: '结果验收', result_repair: '报告补正',
      plan_check: '计划复查', updater: '图更新', reviewer: '修改审计',
    },
    en: {
      title: 'Transaction graph', progress: '{done}/{total} tasks successful', unitProgress: '{done}/{total} units passed', active: 'Current transaction', ready: 'Ready to start',
      noReady: 'No transaction ready to start', retry: 'Refresh', loading: 'Loading transaction graph…', unavailable: 'Transaction graph is unavailable', stale: 'Showing last known state',
      recovering: 'Current transaction awaits reconciliation', pending: 'Status update awaits reconciliation',
      waiting: 'Execution is on hold until the current state is reconciled',
      tree: 'Transaction hierarchy', details: 'Transaction relationships', incoming: 'Entry conditions:', conditionSeparator: ': ',
      noEdges: 'No entry conditions',
      rulePass: 'Passed', ruleWait: 'Waiting for predecessors', complete: 'Complete', inProgress: 'In progress', pendingNode: 'Pending', inactive: 'Branch not activated',
      incomplete: 'Incomplete', skipped: 'Skipped', failed: 'Failed', blocked: 'Blocked', unsatisfied: 'Unsatisfied', grouped: 'Group incomplete',
      fullscreen: 'Full screen', exitFullscreen: 'Exit full screen', branchGraph: 'Transaction branch graph',
      prerequisiteMet: 'Prerequisite met', edgeWaiting: 'Awaiting condition', ruleMixed: 'Some conditions match',
      additionalPrerequisites: '+{count} prerequisites',
      scopeLevel: 'Current level', enterGroup: 'Enter group', parentGroup: 'Parent group', terminal: 'Terminal', groupReview: 'Group final review', scopeReview: 'Scope plan review', dispositionReady: 'Disposition available', group_audit: 'Group final review', scope_plan: 'Scope plan review', scope_update: 'Scope update', scope_audit: 'Change audit', scope_blockage: 'Scoped blockage', scope_pause: 'Pause review', task_reporter: 'Task report',
      expandedView: 'Expanded groups', levelView: 'One level', graphView: 'View mode', collapseGroup: 'Collapse {name}', expandGroup: 'Expand {name}', focusGroup: 'Focus {name}', expandAll: 'Expand all', collapseAll: 'Collapse groups', groupTasks: '{count} tasks', groupFlow: 'Groups flow down · Tasks flow right',
      fitGraph: 'Fit graph', actualSize: '100%', zoomIn: 'Zoom in', zoomOut: 'Zoom out', zoomLevel: 'Zoom level', locateTask: 'Locate task',
      locateHelp: 'Show the selected task at actual size; otherwise locate the current task', findTask: 'Find task', selectTask: 'Select a task…',
      canvasCount: '{nodes} nodes · {edges} edges', selectedTask: 'Selected task', entryCount: '{count} entry conditions', unitCard: 'Unit', taskCard: 'Task', groupCard: 'Group',
      branchWaiting: 'Awaiting branch selection', branchExcluded: 'Branch not selected',
      branchChosen: 'Selected path', graphComplete: 'Selected paths complete',
      ruleCondition:'Entry condition', requires: 'After prerequisite', result_work: 'Result rework', anyOutcome: 'Any matching outcome', onBlocked: 'On blocked group audit', onComplete: 'On completion', onIncomplete: 'On incomplete', onCase: 'Case {value}',
      totalIncomplete: '{count} incomplete', totalSkipped: '{count} skipped', totalInactive: '{count} inactive branches',
      totalExcluded: '{count} on unselected paths',
      revision: 'Revision {revision}',
      pause: 'Pause', resume: 'Continue', pausing: 'Pausing after the current step; no further model requests',
      paused: 'Paused normally', interrupted: 'Interrupted; saved state can be continued', running: 'Running in background',
      controlFailed: 'Action not confirmed. Refresh and retry.', planning: 'Preparing the task graph',
      requestStep: 'Model request · step {step}', toolStep: 'Tool execution · {tool}', resultStep: 'Step result received',
      pauseHelp: 'Finish the current request and tool step, then stop before the next model request.',
      resumeHelp: 'Continue after a normal pause, or recover an interruption using saved requests and tool receipts.',
      workflowWaiting: 'Waiting for user choice or native Plan mode', workflowComplete: 'Graph workflow ended',
      workflowBlocked: 'Saved state needs inspection', workflowIdle: 'Workflow awaiting continuation',
      PREPLANNING: 'Planning', EXECUTING: 'Unit execution', result_check: 'Acceptance', result_repair: 'Report repair',
      plan_check: 'Plan review', updater: 'Graph update', reviewer: 'Change audit',
    },
  }
  const statusLabels = {
    ACTIVE: 'inProgress', COMPLETE: 'complete', CONTAINER_INCOMPLETE: 'grouped', INACTIVE: 'inactive',
    INCOMPLETE: 'incomplete', PENDING: 'pendingNode', SKIPPED: 'skipped',
  }
  const dispositions = { FAILED: 'failed', UNSATISFIED: 'unsatisfied', SKIPPED_NOT_RUN: 'skipped' }
  const styles = `
    .tg-dock,.tg-viewer{
      --uf-bg:var(--dsw-alias-bg-base,light-dark(#f8f9fc,#1a1d24));
      --uf-surface:var(--dsw-specific-menu,light-dark(#ffffff,#232833));
      --uf-surface-elevated:var(--dsw-alias-bg-elevated,light-dark(#f2f4f8,#292e38));
      --uf-border:var(--dsw-alias-border-l1,#8885);
      --uf-border-strong:var(--dsw-alias-border-primary,light-dark(#cbd2dd,#4d5665));
      --uf-text:var(--dsw-alias-label-primary,CanvasText);
      --uf-text-muted:var(--dsw-alias-label-secondary,inherit);
      --uf-accent:light-dark(#296ac4,#80b2ff);
      --uf-complete:light-dark(#287552,#6acda0);
      --uf-active:light-dark(#296ac4,#80b2ff);
      --uf-blocked:light-dark(#a36119,#edab5b);
      --uf-failed:light-dark(#aa4242,#fa8585);
      --uf-review:light-dark(#7855a5,#b9a0e7);
      --uf-radius-lg:var(--dsw-radius-lg,12px);
    }
    .tg-dock{--tg-border:var(--uf-border);--tg-panel:var(--uf-surface);--tg-muted:var(--uf-text-muted);container-type:inline-size;box-sizing:border-box;width:calc(100% - 24px);max-width:var(--dsh-composer-card-max-width,860px);margin:0 auto;border:1px solid var(--tg-border);border-radius:var(--uf-radius-lg);background:var(--tg-panel);color:var(--uf-text);font:inherit}
    .tg-dock button{font:inherit;color:inherit;cursor:pointer}
    .tg-dock button:focus-visible,.tg-canvas-scroll:focus-visible{outline:2px solid #4f91ed;outline-offset:-2px}
    .tg-top{display:flex;align-items:center;gap:3px;padding-inline-end:8px}
    .tg-header{display:flex;align-items:center;gap:10px;flex:1 1 auto;padding:7px 10px;border:0;border-radius:8px;background:transparent;text-align:left;font-size:13px!important;min-width:0}
    .tg-heading{font-weight:600;flex:none}.tg-summary{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--tg-muted)}.tg-count{flex:none;font-size:12px;color:var(--tg-muted)}
    .tg-chevron{display:inline-block;flex:none;transition:transform 180ms ease}.tg-header[aria-expanded=true] .tg-chevron{transform:rotate(180deg)}
    .tg-fold{display:grid;grid-template-rows:0fr;opacity:0;transition:grid-template-rows 180ms ease,opacity 150ms ease}
    .tg-fold[data-expanded=true]{grid-template-rows:1fr;opacity:1}.tg-fold-clip{min-height:0;overflow:hidden}
    .tg-body{padding:0 12px 10px;max-height:min(46vh,440px);overflow:auto;overscroll-behavior:contain}.tg-overview{display:flex;align-items:center;gap:8px;justify-content:space-between;margin:4px 0 7px;overflow-wrap:anywhere}
    .tg-overview h3,.tg-area h4,.tg-condition-heading{font-size:13px;margin:0;font-weight:600}
    .tg-overview h3{min-width:0;display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}
    .tg-overview{position:sticky;top:0;z-index:1;background:var(--tg-panel);padding-block:4px}
    .tg-actions{display:flex;align-items:center;gap:7px;flex:none;font-size:11px}
    .tg-dock .tg-control{border:1px solid var(--tg-border);padding:3px 7px;border-radius:6px;background:transparent;font-size:12px;flex:none}
    .tg-control:disabled{cursor:default;opacity:.6}
    .tg-notice{padding:6px 8px;background:#d78c0c20;border-radius:6px;margin:4px 0;font-size:12px;overflow-wrap:anywhere}
    .tg-progress,.tg-ready{display:flex;flex-wrap:wrap;gap:5px 12px;margin:5px 0;font-size:12px;align-items:baseline}.tg-progress{color:var(--tg-muted)}
    .tg-execution{padding:4px 10px 8px}.tg-execution .tg-actions{margin-top:5px}
    .tg-ready button,.tg-link-button{border:0;background:transparent;padding:0;text-align:left;text-decoration:underline;text-decoration-thickness:1px;text-underline-offset:2px;overflow-wrap:anywhere;max-width:100%}
    .tg-grid{display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,1fr);gap:8px;margin-top:8px}
    .tg-area{min-width:0;padding:8px;border:1px solid var(--tg-border);border-radius:8px;overflow-wrap:anywhere}
    .tg-area h4{margin-bottom:6px}
    .tg-tree,.tg-tree ol{list-style:none;margin:0;padding:0}.tg-tree ol{margin-inline-start:8px;padding-inline-start:8px;border-inline-start:1px solid var(--tg-border)}
    .tg-node{display:flex;align-items:baseline;gap:5px;flex-wrap:wrap;width:100%;text-align:left;border:0;border-radius:5px;background:transparent;padding:4px 3px;font-size:12px!important;overflow-wrap:anywhere;transition:background-color 140ms ease}
    .tg-node:hover,.tg-node[aria-pressed=true]{background:#4f91ed21}.tg-node[aria-current=step]{outline:1px solid #4f91ed;outline-offset:-1px}.tg-node-name{min-width:0;max-width:100%;overflow-wrap:anywhere;display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}.tg-node[data-kind=container] .tg-node-name{font-weight:650}
    .tg-badge{padding:0 4px;border-radius:4px;background:#8882;font-size:10px;line-height:16px}
    .tg-badge:is([data-state=complete],[data-state=rulePass]){background:#3399682c}.tg-badge[data-state=inProgress]{background:#4f91ed35}
    .tg-badge:is([data-state=blocked],[data-state=incomplete],[data-state=unsatisfied]){background:#d78c0c2c}
    .tg-badge[data-state=failed]{background:#d452522f}
    .tg-current,.tg-conditions{font-size:12px;line-height:1.4;overflow-wrap:anywhere}.tg-current{margin-bottom:7px}.tg-current .tg-badge{margin-inline-start:6px}
    .tg-conditions{list-style:decimal;margin:4px 0 0;padding-inline-start:1.7em}.tg-conditions li+li{margin-top:4px}.tg-no-conditions{margin:4px 0 0;color:var(--tg-muted);font-size:12px}

    .tg-viewer{
      --tg-panel:var(--uf-bg);
      --tg-card-fill:var(--uf-surface-elevated);
      --tg-card-border:var(--uf-border-strong);
      --tg-complete:var(--uf-complete);
      --tg-active:var(--uf-active);
      --tg-blocked:var(--uf-blocked);
      --tg-failed:var(--uf-failed);
      --tg-review:var(--uf-review);
      box-sizing:border-box;position:fixed;inset:0;width:100%;height:100%;max-width:none;max-height:none;margin:0;padding:18px 22px;border:0;overflow:hidden;background:var(--tg-panel);color:inherit;display:grid;grid-template-rows:auto auto minmax(0,1fr) auto;gap:12px;opacity:0;transform:translateY(8px) scale(.995);transition:opacity 180ms ease,transform 180ms ease,display 180ms allow-discrete,overlay 180ms allow-discrete
    }
    .tg-viewer:not([open]){display:none}.tg-viewer[open]{opacity:1;transform:none}
    @starting-style{.tg-viewer[open]{opacity:0;transform:translateY(8px) scale(.995)}}
    .tg-viewer-header{display:flex;align-items:center;justify-content:space-between;gap:10px 20px;flex-wrap:wrap}
    .tg-viewer-heading{min-width:0;flex:1 1 320px}.tg-viewer-header h2{margin:3px 0;font-size:20px;line-height:1.35;overflow-wrap:anywhere;display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}.tg-viewer-eyebrow{color:var(--tg-muted);font-size:11px;letter-spacing:.04em}
    .tg-viewer-header .tg-actions{flex:0 1 auto;flex-wrap:wrap}.tg-viewer .tg-area{max-height:min(22vh,190px);overflow:auto}
    .tg-viewer .tg-control{min-height:30px;padding:4px 9px;border-radius:7px;background:var(--tg-card-fill)}
    .tg-viewer .tg-execution{padding:0;display:flex;align-items:center;flex-wrap:wrap;gap:4px 12px}.tg-viewer .tg-execution .tg-actions{margin:0}.tg-viewer .tg-execution .tg-progress{margin:3px 0}.tg-viewer .tg-notice{flex-basis:100%;margin:4px 0;max-height:12vh;overflow:auto}
    .tg-inspector{min-width:0;border:1px solid var(--tg-border);border-radius:10px;background:color-mix(in srgb,var(--tg-panel),currentColor 2%);overflow:hidden}
    .tg-inspector summary{display:flex;align-items:center;gap:8px;padding:10px 12px;cursor:pointer;font-size:12px;list-style:none;min-width:0}.tg-inspector summary::-webkit-details-marker{display:none}.tg-inspector summary:before{content:'›';font-size:18px;line-height:1;transition:transform 120ms}.tg-inspector[open] summary:before{transform:rotate(90deg)}
    .tg-inspector summary>strong{flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.tg-inspector-label,.tg-inspector-count{flex:none;color:var(--tg-muted)}
    .tg-inspector .tg-area{border:0;border-top:1px solid var(--tg-border);border-radius:0;padding:10px 12px}.tg-inspector .tg-area>h4{display:none}.tg-inspector summary:focus-visible{outline:2px solid var(--tg-active);outline-offset:-3px}
    .tg-legend{display:flex;flex-wrap:wrap;gap:5px 16px;margin:0;padding:0;list-style:none;color:var(--tg-muted);font-size:12px}
    .tg-legend li{display:flex;align-items:center;gap:5px}
    .tg-wire,.tg-legend-mark{--tg-line:light-dark(#676d76,#b0b8c6);--tg-line-opacity:.78}
    :is(.tg-wire,.tg-legend-mark)[data-state=branchChosen]{--tg-line:var(--tg-active);--tg-line-opacity:1}
    :is(.tg-wire,.tg-legend-mark)[data-state=prerequisiteMet]{--tg-line:var(--tg-complete);--tg-line-opacity:1}
    :is(.tg-wire,.tg-legend-mark)[data-state=blocked]{--tg-line:var(--tg-blocked);--tg-line-opacity:1}
    :is(.tg-wire,.tg-legend-mark)[data-state=ruleMixed]{--tg-line:var(--tg-review);--tg-line-opacity:1}
    :is(.tg-wire,.tg-legend-mark)[data-state=branchExcluded]{--tg-line-opacity:.62}
    .tg-legend-mark{width:16px;border-top:2px solid var(--tg-line);opacity:var(--tg-line-opacity)}
    .tg-legend-mark[data-state=dispositionReady]{--tg-line:var(--tg-review);border-top-style:dashed}
    .tg-legend-mark[data-state=branchExcluded]{border-top-style:dashed}
    .tg-canvas-stage[data-hierarchy=true]{grid-template-rows:auto auto minmax(0,1fr)}
    .tg-canvas-stage{display:grid;grid-template-rows:auto minmax(0,1fr);min-height:0;min-width:0;gap:8px}
    .tg-scope-nav{display:flex;align-items:center;gap:8px;min-width:0;flex-wrap:wrap;font-size:12px}.tg-scope-nav strong{flex:1;min-width:80px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.tg-wire[data-state=dispositionReady]{stroke:var(--tg-review);stroke-dasharray:5 3}.tg-badge[data-state=groupReview],.tg-badge[data-state=scopeReview]{color:var(--tg-review,#b9a0e7)}
    .tg-view-mode{display:flex;gap:2px;padding:2px;border:1px solid var(--tg-border);border-radius:9px;flex:none}.tg-view-mode .tg-control{border:0;background:transparent}.tg-view-mode .tg-control[aria-pressed=true]{background:color-mix(in srgb,var(--tg-card-fill),var(--tg-active) 18%);color:var(--tg-active)}
    .tg-group-hint{color:var(--tg-muted);font-size:11px;flex:1;min-width:100px}
    .tg-group-frame{box-sizing:border-box;position:absolute;border:1px solid var(--tg-card-border);border-radius:14px;background:color-mix(in srgb,var(--tg-panel),var(--tg-active) 4%);pointer-events:none;overflow:hidden}
    .tg-group-frame[data-selected=true],.tg-group-frame[data-active=true]{border-color:var(--tg-active)}.tg-group-frame[data-selected=true]{box-shadow:0 0 0 1px var(--tg-active)}
    .tg-group-header{display:flex;align-items:center;gap:8px;height:58px;padding:8px 12px;border-bottom:1px solid var(--tg-border);background:color-mix(in srgb,var(--tg-panel),var(--tg-active) 8%);pointer-events:auto}
    .tg-group-select{flex:1;min-width:0;display:flex;align-items:center;gap:8px;text-align:left;border:0;background:transparent;padding:0}.tg-group-select strong{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:14px}.tg-group-select .tg-badge{flex:none}.tg-group-count{font-size:11px;color:var(--tg-muted);white-space:nowrap}
    .tg-group-select:focus-visible,.tg-group-header button:focus-visible{outline:2px solid var(--tg-active);outline-offset:2px}.tg-collapsed-group{position:absolute;pointer-events:none}.tg-collapsed-group .tg-card{inset:0;width:100%;height:100%;pointer-events:auto;padding-right:48px}.tg-collapsed-group>.tg-control{position:absolute;right:8px;top:8px;pointer-events:auto}
    .tg-canvas-toolbar{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:7px 12px}.tg-canvas-tools{display:flex;align-items:center;gap:5px;flex-wrap:wrap;min-width:0}.tg-canvas-count{font-size:11px;color:var(--tg-muted);white-space:nowrap}.tg-zoom-value{font-size:11px;min-width:38px;text-align:center;font-variant-numeric:tabular-nums;color:var(--tg-muted)}
    .tg-task-select{font:inherit;font-size:12px;color:inherit;background:var(--tg-card-fill);border:1px solid var(--tg-border);border-radius:7px;min-width:0;max-width:250px;width:210px;min-height:30px;padding:4px 7px}
    .tg-canvas-scroll{display:flex;min-height:0;min-width:0;overflow:auto;overscroll-behavior:contain;border:1px solid var(--tg-border);border-radius:12px;background-color:color-mix(in srgb,var(--tg-panel),currentColor 1%);background-image:radial-gradient(color-mix(in srgb,var(--tg-border),transparent 28%) .7px,transparent .7px);background-size:20px 20px;scrollbar-width:thin;scrollbar-color:var(--tg-border) transparent}
    .tg-canvas-frame{flex:none;position:relative;margin:auto;overflow:hidden}.tg-canvas{position:absolute;inset:0;transform-origin:0 0}.tg-wires{position:absolute;inset:0;pointer-events:none}
    .tg-wire{fill:none;stroke:var(--tg-line);stroke-width:2;stroke-linecap:round;stroke-linejoin:round;opacity:var(--tg-line-opacity);pointer-events:stroke}
    .tg-wire[data-state=branchExcluded]{stroke-dasharray:5 5}.tg-wire[data-state=branchChosen]{stroke-width:2.6}
    .tg-wire[data-emphasis=muted]{opacity:.44}.tg-wire[data-emphasis=focused]{opacity:1;stroke-width:2.8}.tg-wire:hover{opacity:1;stroke-width:3.5}
    .tg-wire-caption{pointer-events:none;overflow:visible}.tg-wire-label{display:block;box-sizing:border-box;padding:3px 5px;border:1px solid var(--tg-border);border-radius:5px;background:var(--tg-panel);color:inherit;font-size:10px;line-height:16px;white-space:nowrap;text-overflow:ellipsis;overflow:hidden;text-align:center}
    .tg-dock .tg-card{--tg-card-accent:var(--tg-card-border);box-sizing:border-box;position:absolute;display:flex;flex-direction:column;align-items:stretch;justify-content:center;gap:7px;padding:11px 13px;overflow:hidden;text-align:left;border:1px solid var(--tg-card-border);border-inline-start:4px solid var(--tg-card-accent);border-radius:11px;background:var(--tg-card-fill);box-shadow:0 3px 9px #00000010;transition:background-color 140ms ease,border-color 140ms ease}
    .tg-dock .tg-card:is([data-state=complete],[data-state=rulePass]){--tg-card-accent:var(--tg-complete)}
    .tg-dock .tg-card[data-state=failed]{--tg-card-accent:var(--tg-failed)}
    .tg-dock .tg-card:is([data-state=blocked],[data-state=incomplete],[data-state=unsatisfied]){--tg-card-accent:var(--tg-blocked)}
    .tg-dock .tg-card[data-state=inProgress]{--tg-card-accent:var(--tg-active)}
    .tg-dock .tg-card:is([data-state=branchExcluded],[data-state=branchWaiting]){border-style:dashed;box-shadow:none}.tg-dock .tg-card[data-state=branchExcluded]{background:color-mix(in srgb,var(--tg-panel),var(--tg-card-fill) 55%);color:var(--tg-muted)}
    .tg-dock .tg-card:hover{background:color-mix(in srgb,var(--tg-card-fill),var(--tg-active) 8%)}
    .tg-dock .tg-card[aria-pressed=true]{background:color-mix(in srgb,var(--tg-card-fill),var(--tg-active) 15%);border-color:var(--tg-active);border-inline-start-color:var(--tg-card-accent);box-shadow:0 0 0 1px var(--tg-active)}
    .tg-card-title{font-size:14px;line-height:1.4;font-weight:650;overflow-wrap:anywhere;display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden;flex-shrink:0}
    .tg-card-group{font-size:10px;line-height:1.3;color:var(--tg-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%;flex-shrink:0}
    .tg-card-states{display:flex;gap:5px;max-width:100%;white-space:nowrap}.tg-card-states .tg-badge{min-width:0;overflow:hidden;text-overflow:ellipsis}
    .tg-card-states .tg-badge[data-state]{font-size:11px;line-height:18px;background:color-mix(in srgb,var(--tg-card-fill),var(--tg-card-accent) 20%)}
    @container (max-width:580px){.tg-grid{grid-template-columns:minmax(0,1fr)}.tg-tree ol{margin-inline-start:3px;padding-inline-start:4px}}
    @container (max-width:250px){.tg-top,.tg-header,.tg-overview,.tg-actions{flex-wrap:wrap}.tg-top{padding:4px;gap:3px}.tg-header{padding:3px;gap:4px}.tg-summary{flex-basis:100%;order:1}.tg-count{flex:1 1 auto;min-width:0;overflow-wrap:anywhere}.tg-body{padding-inline:4px}.tg-area{padding:4px}.tg-tree ol{margin-inline-start:1px;padding-inline-start:2px}.tg-actions{flex:0 1 auto;min-width:0}}
    @media(max-width:580px){.tg-viewer{padding:10px;gap:9px}.tg-viewer-header{gap:7px}.tg-viewer-header h2{font-size:16px}.tg-viewer-header .tg-actions{gap:5px}.tg-canvas-toolbar{gap:6px}.tg-task-select{width:180px;max-width:100%}.tg-inspector-count{display:none}.tg-inspector summary{padding:8px}.tg-inspector-label{font-size:11px}.tg-viewer .tg-area{max-height:20vh}}
    @media(max-height:520px){.tg-viewer{padding:8px 12px;gap:6px}.tg-viewer-header{gap:4px}.tg-viewer-header h2{font-size:16px;-webkit-line-clamp:1}.tg-viewer-eyebrow{display:none}.tg-viewer .tg-area{max-height:24vh}.tg-viewer .tg-execution .tg-progress{font-size:11px}.tg-viewer .tg-notice{max-height:42px}.tg-legend{font-size:10px;gap:3px 10px}.tg-inspector summary{padding:6px 10px}}
    @media(prefers-reduced-motion:reduce){.tg-viewer,.tg-fold,.tg-chevron,.tg-node,.tg-dock .tg-card{transition:none}}
  `

  const contribution = createRemoteContribution(z)
  const statusResult = contribution.descriptors[0].result.create()
  function nodeState(node) {
    if (node.ruleState && !node.gate) return {PASS:'rulePass',FAILED:'failed',BLOCK:'blocked',WAITING:'ruleWait',ACTIVE:'inProgress',READY:'pendingNode'}[node.ruleState]
    if (node.gate) return { GROUP_REVIEW: 'groupReview', PLAN_REVIEW: 'scopeReview', GRAPH_UPDATE: 'scope_update', GRAPH_AUDIT: 'scope_audit', PAUSE_REVIEW: 'scope_pause', WAITING_USER: 'paused', BLOCKAGE: 'scope_blockage' }[node.gate]
    if (expandedUnit(node) && node.selectedBranch?.outcome === 'blocked') return 'blocked'
    if (node.branchState === 'NOT_SELECTED') return 'branchExcluded'
    if (node.branchState === 'WAITING' && !node.disposition) return 'branchWaiting'
    return dispositions[node.disposition] ?? (node.blocked ? 'blocked' : statusLabels[node.status])
  }
  function badge(node, t) {
    const state = nodeState(node)
    return h('span', { className: 'tg-badge', 'data-state': state }, t(state))
  }
  function edgeText(edge, t) {
    if (edge.kind === 'prerequisite') return t('requires')
    if (edge.kind === 'rule') return t('ruleCondition')
    if (edge.kind === 'case') return t('onCase', { value: edge.case })
    return t(edge.outcome === 'blocked' ? 'onBlocked' : edge.outcome === 'complete' ? 'onComplete' : 'onIncomplete')
  }
  function Conditions({ selected, conditions, entryEdges = [], t, onSelect }) {
    if (!selected) return null
    return h('section', { className: 'tg-area', 'aria-label': t('details') },
      h('h4', null, t('details')),
      h('div', { className: 'tg-current' }, h('strong', null, selected.label), badge(selected, t)),
      selected.ruleText?.map((line,i)=>h('p',{key:i},line)),
      selected.acceptance && h('p', { className: 'tg-acceptance' }, selected.acceptance),
      h('h5', { className: 'tg-condition-heading' }, t('incoming')),
      entryEdges.filter(edge => edge.kind === 'route').length > 1 && h('p', { className: 'tg-condition-kind' }, t('anyOutcome')),
      conditions.length ? h('ol', { className: 'tg-conditions' }, conditions.map(node =>
        h('li', { key: node.id },
          h('button', { type: 'button', className: 'tg-link-button', onClick: () => onSelect(node.id) }, node.label),
          t('conditionSeparator'), t(nodeState(node)),
          entryEdges.some(edge => edge.from === node.id && edge.kind !== 'prerequisite') &&
            h('div', { className: 'tg-condition-kind' }, entryEdges.filter(edge => edge.from === node.id).map(edge => edgeText(edge, t)).join(' / '))))) :
        h('p', { className: 'tg-no-conditions' }, t('noEdges')))
  }
  function BranchCanvas({ graph, selected, active, t, onSelect }) {
    const [scopeId, setScope] = useState(graph.hierarchy?.focusScopeId)
    const [mode, setMode] = useState(() => typeof window !== 'undefined' && window.innerWidth >= 1000 ? 'expanded' : 'level')
    const [collapsedIds, setCollapsed] = useState([])
    const revealTarget = useRef(null)
    const expanded = Boolean(graph.hierarchy && mode === 'expanded')
    const byId = useMemo(() => new Map(graph.nodes.map(node => [node.id, node])), [graph])
    function ancestorsOf(id) {
      const seen = new Set()
      for (let parent = byId.get(id)?.parent; parent && !seen.has(parent); parent = byId.get(parent)?.parent) seen.add(parent)
      return seen
    }
    const scope = graph.nodes.find(node => node.id === scopeId && expandedUnit(node))
      ?? graph.nodes.find(node => node.parent === null)
    const layout = useMemo(() => branchLayout(graph, scope?.id, { expandedGroups: expanded, collapsedIds }), [graph, scope?.id, expanded, collapsedIds])
    const groups = layout.groups ?? [], visibleItems = [...layout.cards, ...groups]
    useEffect(() => {
      if (!expanded && graph.hierarchy && directUnit(selected) && selected.parent && selected.parent !== scope?.id) {
        setScope(selected.parent); setZoom({ scale: 1, mode: 'initial' })
      }
      if (expanded && selected && !visibleItems.some(item => item.node.id === selected.id)) {
        const ancestors = ancestorsOf(selected.id)
        if (collapsedIds.some(id => ancestors.has(id))) {
          revealTarget.current = selected.id
          setCollapsed(old => old.filter(id => !ancestors.has(id)))
        }
      }
    }, [selected?.id, expanded])
    const enter = id => { setMode('level'); setScope(id); onSelect(id); setZoom({ scale: 1, mode: 'initial' }) }
    const changeMode = value => { setMode(value); setZoom({ scale: 1, mode: 'initial' }) }
    const toggleGroup = id => { setCollapsed(old => old.includes(id) ? old.filter(value => value !== id) : [...old, id]); onSelect(id); setZoom({ scale: 1, mode: 'initial' }) }

    const arrowId = useId()
    const scroller = useRef(null), pendingCenter = useRef(null)
    const [size, setSize] = useState({ width: 0, height: 0 })
    const [zoom, setZoom] = useState({ scale: 1, mode: 'initial' })
    const visibleId = id => [id, ...(expanded ? ancestorsOf(id) : [])].find(value => visibleItems.some(card => card.node.id === value))
    const focusId = visibleId(selected?.id) ?? visibleId(active?.id)
    const locateId = focusId ?? layout.cards[0]?.node.id
    const fitScale = () => Math.min(1, Math.max(.001, (size.width - 24) / layout.width), Math.max(.001, (size.height - 24) / layout.height))
    useEffect(() => {
      const node = scroller.current
      const resize = () => setSize(old => old.width === node.clientWidth && old.height === node.clientHeight ? old
        : { width: node.clientWidth, height: node.clientHeight })
      const observer = new ResizeObserver(resize); observer.observe(node); resize()
      return () => observer.disconnect()
    }, [])
    function zoomTo(scale, { target, mode = 'manual' } = {}) {
      const node = scroller.current, card = visibleItems.find(card => card.node.id === target)
      if (!node) return
      pendingCenter.current = card ? { x: card.x + (card.width ?? layout.cardWidth) / 2, y: card.y + (groups.includes(card) ? 58 : card.height ?? layout.cardHeight) / 2 }
        : { x: (node.scrollLeft + node.clientWidth / 2 - Math.max(0, (node.clientWidth - layout.width * zoom.scale) / 2)) / zoom.scale,
          y: (node.scrollTop + node.clientHeight / 2 - Math.max(0, (node.clientHeight - layout.height * zoom.scale) / 2)) / zoom.scale }
      setZoom({ scale, mode })
    }
    useEffect(() => {
      if (!revealTarget.current || !visibleItems.some(item => item.node.id === revealTarget.current)) return
      const target = revealTarget.current; revealTarget.current = null
      zoomTo(1, { target })
    }, [layout])
    useEffect(() => {
      if (!size.width || !size.height || zoom.mode === 'manual') return
      const scale = fitScale()
      if (zoom.mode === 'initial' && scale < (expanded ? .6 : .7)) zoomTo(.9, { target: locateId })
      else setZoom(old => old.scale === scale && old.mode === 'fit' ? old : { scale, mode: 'fit' })
    }, [size.width, size.height, layout.width, layout.height, zoom.mode])
    useEffect(() => {
      const center = pendingCenter.current
      if (!center || !scroller.current) return
      pendingCenter.current = null
      const node = scroller.current
      node.scrollTo({ left: center.x * zoom.scale - node.clientWidth / 2, top: center.y * zoom.scale - node.clientHeight / 2 })
    }, [zoom])
    const wires = layout.wires.map(wire => {
      const focusAncestors = expanded ? ancestorsOf(focusId) : new Set()
      const emphasis = !focusId ? 'normal' : wire.edge.from === focusId || wire.edge.to === focusId
        || focusAncestors.has(wire.edge.from) || focusAncestors.has(wire.edge.to) ? 'focused' : 'muted'
      const label = wire.state === 'dispositionReady' ? t('dispositionReady') : edgeText(wire.edge, t)
      return h('g', { key: wire.key, transform: `translate(${wire.offsetX ?? 0} ${wire.offsetY ?? 0})` },
        h('path', { className: 'tg-wire', 'data-state': wire.state, 'data-emphasis': emphasis, 'data-edge-from': wire.edge.from, 'data-edge-to': wire.edge.to, 'data-edge-scope': wire.scopeId, d: wire.path, markerEnd: `url(#${arrowId})` },
          h('title', null, `${wire.from.label} → ${wire.to.label} · ${label} · ${t(wire.state)}`)),
        wire.showLabel && h('foreignObject', { className: 'tg-wire-caption', x: wire.labelX - wire.labelWidth / 2, y: wire.labelY - 18,
          width: wire.labelWidth, height: 24 }, h('span', { xmlns: 'http://www.w3.org/1999/xhtml', className: 'tg-wire-label', title: label }, label)))
    })
    const cards = layout.cards.map(({ node, group, ordinal, x, y, width, height, additionalPrerequisites }) => {
      const collapsible = expanded && expandedUnit(node)
      const card = h('button', {
      key: node.id, type: 'button', className: 'tg-card', 'data-state': nodeState(node),
      'data-node-id': node.id,
      'aria-pressed': selected?.id === node.id, 'aria-current': active?.id === node.id ? 'step' : undefined,
      style: collapsible ? undefined : { left: x, top: y, width: width ?? layout.cardWidth, height: height ?? layout.cardHeight },
      onClick: () => onSelect(node.id), onDoubleClick: () => { if (graph.hierarchy && expandedUnit(node)) enter(node.id) }, title: node.label,
    }, h('span', { className: 'tg-card-group', title: group ?? undefined }, `${t(node.kind === 'unit' ? 'unitCard' : expandedUnit(node) ? 'groupCard' : 'taskCard')} ${String(ordinal).padStart(2, '0')}`, group && ` · ${group}`),
    h('strong', { className: 'tg-card-title' }, node.label),
    h('span', { className: 'tg-card-states' }, badge(node, t), node.isTerminal && h('span', { className: 'tg-badge' }, t('terminal')),
      additionalPrerequisites > 0 && h('span', { className: 'tg-badge' },
        t('additionalPrerequisites', { count: additionalPrerequisites }))))
      return collapsible ? h('div', { key: node.id, className: 'tg-collapsed-group', style: { left: x, top: y, width, height } }, card,
        h('button', { type: 'button', className: 'tg-control', 'aria-expanded': false, 'aria-label': t('expandGroup', { name: node.label }), onClick: () => toggleGroup(node.id) }, '+')) : card
    })
    const frames = groups.map(group => h('section', { key: group.node.id, className: 'tg-group-frame', 'data-node-id': group.node.id,
      'data-selected': selected?.id === group.node.id, 'data-active': ancestorsOf(active?.id).has(group.node.id), 'aria-label': group.node.label,
      style: { left: group.x, top: group.y, width: group.width, height: group.height } },
      h('div', { className: 'tg-group-header' },
        h('button', { type: 'button', className: 'tg-group-select', 'aria-pressed': selected?.id === group.node.id, onClick: () => onSelect(group.node.id), title: group.node.label },
          h('strong', null, group.node.label), badge(group.node, t), group.node.isTerminal && h('span', { className: 'tg-badge' }, t('terminal'))),
        h('span', { className: 'tg-group-count' }, t('groupTasks', { count: group.taskCount })),
        h('button', { type: 'button', className: 'tg-control', 'aria-label': t('focusGroup', { name: group.node.label }), onClick: () => enter(group.node.id) }, '↗'),
        h('button', { type: 'button', className: 'tg-control', 'aria-expanded': true, 'aria-label': t('collapseGroup', { name: group.node.label }), onClick: () => toggleGroup(group.node.id) }, '−'))))
    return h('div', { className: 'tg-canvas-stage', 'data-hierarchy': Boolean(graph.hierarchy), 'data-view': expanded ? 'expanded' : 'level', 'data-scope-id': scope?.id },
      graph.hierarchy && h('nav', { className: 'tg-scope-nav', 'aria-label': t('scopeLevel') },
        h('div', { className: 'tg-view-mode', role: 'group', 'aria-label': t('graphView') }, ['expanded', 'level'].map(value =>
          h('button', { key: value, type: 'button', className: 'tg-control', 'aria-pressed': mode === value, onClick: () => changeMode(value) }, t(value === 'expanded' ? 'expandedView' : 'levelView')))),
        expanded ? h(React.Fragment, null, h('span', { className: 'tg-group-hint' }, t('groupFlow')),
          h('button', { type: 'button', className: 'tg-control', onClick: () => { setCollapsed([]); setZoom({ scale: 1, mode: 'initial' }) } }, t('expandAll')),
          h('button', { type: 'button', className: 'tg-control', onClick: () => { setCollapsed(graph.nodes.filter(node => expandedUnit(node) && node.parent).map(node => node.id)); setZoom({ scale: 1, mode: 'initial' }) } }, t('collapseAll')))
          : h(React.Fragment, null, h('button', { type: 'button', className: 'tg-control', disabled: !scope.parent, onClick: () => enter(scope.parent) }, t('parentGroup')),
            h('strong', { title: scope.label }, scope.label), badge(scope, t),
            expandedUnit(selected) && selected.parent === scope.id && h('button', { type: 'button', className: 'tg-control', onClick: () => enter(selected.id) }, t('enterGroup')))),
      h('div', { className: 'tg-canvas-toolbar' },
        h('div', { className: 'tg-canvas-tools' }, h('span', { className: 'tg-canvas-count' }, t('canvasCount', { nodes: visibleItems.length, edges: layout.wires.length })),
          h('select', { className: 'tg-task-select', 'aria-label': t('findTask'), value: focusId ?? '', onChange: event => {
            const id = event.target.value
            if (id) {
              onSelect(id)
              if (visibleItems.some(item => item.node.id === id)) zoomTo(1, { target: id })
              else { revealTarget.current = id; const parents = ancestorsOf(id); setCollapsed(old => old.filter(value => !parents.has(value))) }
            }
          } }, h('option', { value: '', disabled: true }, t('selectTask')), (expanded ? graph.nodes.filter(node => node.parent) : layout.cards.map(card => card.node)).map((node, index) =>
            h('option', { key: node.id, value: node.id }, `${index + 1}. ${expanded && byId.get(node.parent)?.parent ? byId.get(node.parent).label + ' / ' : ''}${node.label}`)))),
        h('div', { className: 'tg-canvas-tools' },
          h('button', { type: 'button', className: 'tg-control', onClick: () => setZoom({ scale: fitScale(), mode: 'fit' }) }, t('fitGraph')),
          h('button', { type: 'button', className: 'tg-control', 'aria-label': t('zoomOut'), title: t('zoomOut'), disabled: zoom.scale <= .08,
            onClick: () => zoomTo(Math.max(.08, zoom.scale / 1.25)) }, '−'),
          h('output', { className: 'tg-zoom-value', 'aria-label': t('zoomLevel') }, `${Math.round(zoom.scale * 100)}%`),
          h('button', { type: 'button', className: 'tg-control', 'aria-label': t('zoomIn'), title: t('zoomIn'), disabled: zoom.scale >= 2,
            onClick: () => zoomTo(Math.min(2, Math.max(.1, zoom.scale * 1.25))) }, '+'),
          h('button', { type: 'button', className: 'tg-control', onClick: () => zoomTo(1) }, t('actualSize')),
          h('button', { type: 'button', className: 'tg-control', disabled: !locateId, title: t('locateHelp'), onClick: () => zoomTo(1, { target: locateId }) }, t('locateTask')))),
      h('div', { className: 'tg-canvas-scroll', ref: scroller, 'data-ready': zoom.mode !== 'initial', tabIndex: 0, role: 'region', 'aria-label': t('branchGraph') },
      h('div', { className: 'tg-canvas-frame', style: { width: layout.width * zoom.scale, height: layout.height * zoom.scale } },
      h('div', { className: 'tg-canvas', style: { width: layout.width, height: layout.height, transform: `scale(${zoom.scale})` } },
        frames,
        h('svg', { className: 'tg-wires', 'aria-hidden': true, width: layout.width, height: layout.height },
          h('defs', null, h('marker', { id: arrowId, viewBox: '0 0 8 8', refX: 7, refY: 4, markerWidth: 5, markerHeight: 5, orient: 'auto' },
            h('path', { d: 'M 0 0 L 8 4 L 0 8 Z', fill: 'context-stroke' }))),
          wires),
        cards))))
  }
  function ExecutionControls({ execution, t, pending, failed, allowed, control }) {
    if (!execution) return null
    const labels = { running: 'running', pausing: 'pausing', paused: execution.pauseKind === 'normal' ? 'paused' : 'interrupted',
      interrupted: 'interrupted', waiting: 'workflowWaiting', complete: 'workflowComplete', blocked: 'workflowBlocked', idle: 'workflowIdle' }
    const activity = execution.activity
    const stage = activity && (locale.en[activity.stage] ? t(activity.stage) : activity.stage)
    return h('div', { className: 'tg-execution' },
      h('div', { className: 'tg-progress', role: 'status', 'aria-live': 'polite' },
        h('strong', null, t(labels[execution.state])),
        activity && h('span', null, stage, activity.taskLabel ? ' · ' + activity.taskLabel : '', activity.kind === 'boundary' ? '' : ' · ', activity.kind === 'boundary' ? '' : activity.kind === 'model' ? t('requestStep', { step: activity.step })
          : activity.kind === 'tool' ? h('span', { title: activity.tool, 'data-tool-id': activity.tool },
            t('toolStep', { tool: toolDisplay.label(activity.tool) })) : t('resultStep')),
        activity && h('time', { dateTime: activity.at }, new Date(activity.at).toLocaleTimeString())),
      h('div', { className: 'tg-actions' },
        execution.canPause && h('button', { type: 'button', className: 'tg-control', disabled: !allowed || pending || failed,
          title: t('pauseHelp'), onClick: () => control('pause') }, t('pause')),
        execution.canResume && h('button', { type: 'button', className: 'tg-control', disabled: !allowed || pending || failed,
          title: t('resumeHelp'), onClick: () => control('resume') }, t('resume'))),
      execution.reason && ['interrupted', 'blocked'].includes(execution.state) && h('p', { className: 'tg-notice' }, execution.reason))
  }
  function GraphPanel({ graph, t, busy, failed, refresh, executionProps, controlError }) {
    const [expanded, setExpanded] = useState(false)
    const [selectedId, setSelected] = useState(null)
    const [viewerVisited, setViewerVisited] = useState(false)
    const [detailsOpen, setDetailsOpen] = useState(() => !graph.hierarchy && typeof window !== 'undefined' && window.matchMedia('(min-height: 600px)').matches)
    const viewer = useRef(null)
    const panelBody = useRef(null)
    const bodyId = useId()
    const viewerId = useId()
    const viewerTitleId = useId()
    const model = graphPresentation(graph, selectedId)
    const { active, selected, progress } = model
    useEffect(() => {
      if (!expanded) return
      const body = panelBody.current, current = body?.querySelector('[aria-current=step]')
      if (!current) return
      const bounds = body.getBoundingClientRect(), task = current.getBoundingClientRect()
      if (task.top < bounds.top || task.bottom > bounds.bottom)
        body.scrollTop += task.top - bounds.top - (body.clientHeight - task.height) / 2
    }, [expanded])
    let current = t('noReady')
    if (active) current = `${t(graph.active.recoveryRequired ? 'recovering' : 'active')} · ${active.label}`
    else if (graph.pending) current = t('pending')
    else if (graph.hierarchy?.pending) current = t(graph.hierarchy.pending.kind === 'GROUP_REVIEW' ? 'groupReview' : 'scopeReview')
    else if (model.children.get(null)?.[0]?.status === 'COMPLETE') current = t('graphComplete')
    else if (progress.ready) current = `${t('ready')} · ${progress.ready}`
    const title = failed ? `${t('stale')} · ${current}` : current
    const progressText = t(graph.hierarchy?.version === 2 ? 'unitProgress' : 'progress', { done: progress.complete, total: progress.total })
    const conditionProps = { selected, conditions: model.conditions, entryEdges: model.entryEdges, t, onSelect: setSelected }
    const refreshButton = () => h('button', { className: 'tg-control', type: 'button', disabled: busy, onClick: refresh }, t('retry'))
    const notices = () => h(React.Fragment, null,
      controlError && h('p', { className: 'tg-notice', role: 'alert' }, t('controlFailed')),
      failed && h('p', { className: 'tg-notice', role: 'status' }, t('unavailable')),
      graph.pending && h('p', { className: 'tg-notice', role: 'status' }, t('waiting')))
    function openViewer() {
      const dialog = viewer.current
      if (dialog.open) return
      setViewerVisited(true)
      dialog.showModal()
      dialog.querySelector('[data-tg-close]').focus()
    }
    function branch(parent) {
      const rows = model.children.get(parent)
      if (!rows) return null
      return h('ol', { className: parent === null ? 'tg-tree' : undefined }, rows.map(node =>
        h('li', { key: node.id },
          h('button', { className: 'tg-node', type: 'button', 'data-kind': node.kind,
            'aria-pressed': selected?.id === node.id,
            'aria-current': active?.id === node.id ? 'step' : undefined,
            onClick: () => setSelected(node.id) },
          h('span', { className: 'tg-node-name', title: node.label }, node.label), badge(node, t),
          model.legal.has(node.id) && h('span', { className: 'tg-badge' }, t('ready'))),
          branch(node.id))))
    }
    return h('section', { className: 'tg-dock', 'data-testid': 'transaction-graph-dock', 'aria-label': t('title') },
      h('style', null, styles),
      h('div', { className: 'tg-top' },
        h('button', { type: 'button', className: 'tg-header', 'aria-expanded': expanded, 'aria-controls': bodyId,
          onClick: () => setExpanded(value => !value) },
          h('span', { className: 'tg-heading' }, t('title')),
          h('span', { className: 'tg-summary', title, role: 'status' }, title),
          h('span', { className: 'tg-count' }, progressText),
          h('span', { className: 'tg-chevron', 'aria-hidden': true }, '⌄')),
        h('button', { type: 'button', className: 'tg-control', 'aria-haspopup': 'dialog', 'aria-controls': viewerId,
          onClick: openViewer }, t('fullscreen'))),
      h(ExecutionControls, executionProps),
      h('div', { id: bodyId, className: 'tg-fold', 'data-expanded': expanded, 'aria-hidden': !expanded,
        ref: element => { if (element) element.inert = !expanded } },
        h('div', { className: 'tg-fold-clip' }, h('div', { className: 'tg-body', ref: panelBody },
          h('div', { className: 'tg-overview' }, h('h3', { title: graph.title }, graph.title),
            h('div', { className: 'tg-actions' }, h('span', null, t('revision', { revision: graph.revision })), refreshButton())),
          notices(),
          (progress.incomplete > 0 || progress.skipped > 0 || progress.inactive > 0 || progress.excluded > 0) &&
            h('p', { className: 'tg-progress' },
              progress.incomplete > 0 && h('span', null, t('totalIncomplete', { count: progress.incomplete })),
              progress.skipped > 0 && h('span', null, t('totalSkipped', { count: progress.skipped })),
              progress.inactive > 0 && h('span', null, t('totalInactive', { count: progress.inactive })),
              progress.excluded > 0 && h('span', null, t('totalExcluded', { count: progress.excluded }))),
          graph.legalNext.length > 0 && h('div', { className: 'tg-ready' }, h('strong', null, t('ready')),
            graph.nodes.filter(node => model.legal.has(node.id)).map(node => h('button', { type: 'button', className: 'tg-link-button', key: node.id,
              onClick: () => setSelected(node.id) }, node.label))),
          h('div', { className: 'tg-grid' },
            h('section', { className: 'tg-area', 'aria-label': t('tree') }, h('h4', null, t('tree')), branch(null)),
            h(Conditions, conditionProps))))),
      h('dialog', { id: viewerId, ref: viewer, className: 'tg-viewer', 'aria-labelledby': viewerTitleId },
        h('div', { className: 'tg-viewer-header' },
          h('div', { className: 'tg-viewer-heading' }, h('div', { className: 'tg-viewer-eyebrow' }, t('branchGraph')), h('h2', { id: viewerTitleId, title: graph.title }, graph.title)),
          h('div', { className: 'tg-actions' },
            h('span', null, progressText), h('span', null, t('revision', { revision: graph.revision })), refreshButton(),
            h('button', { className: 'tg-control', type: 'button', 'data-tg-close': true,
              onClick: () => viewer.current.close() }, t('exitFullscreen')))),
        h('div', null, h(ExecutionControls, executionProps), notices(),
          h('ul', { className: 'tg-legend' }, ['branchChosen', 'prerequisiteMet', ...(graph.hierarchy ? ['dispositionReady'] : []), ...(graph.edges.some(edge => edge.reference === 'MIXED') ? ['ruleMixed'] : []), 'blocked', 'edgeWaiting', 'branchExcluded'].map(state =>
            h('li', { key: state }, h('span', { className: 'tg-legend-mark', 'data-state': state, 'aria-hidden': true }), t(state))))),
        viewerVisited && h(BranchCanvas, { graph, selected, active, t, onSelect: setSelected }),
        h('details', { className: 'tg-inspector', open: detailsOpen, onToggle: event => setDetailsOpen(event.currentTarget.open) },
          h('summary', null, h('span', { className: 'tg-inspector-label' }, t('selectedTask')),
            h('strong', { title: selected?.label }, selected?.label), selected && badge(selected, t),
            h('span', { className: 'tg-inspector-count' }, t('entryCount', { count: model.conditions.length }))),
          h(Conditions, conditionProps))))
  }

  function makeDock(api, rpcMode) {
    return function TransactionGraphDock({ sessionId, useSession, useAccess, t }) {
      const canRead = typeof useAccess === 'function' ? useAccess('transactionGraphView/status') : true
      const canControl = typeof useAccess === 'function' ? useAccess('transactionGraphView/control') : true
      const opened = useSession(session => session.openState === 'open' && !session.removed)
      const running = useSession(session => session.running)
      const [result, setResult] = useState(null)
      const [refreshCount, requestRefresh] = useState(0)
      const [controlPending, setControlPending] = useState(false)
      const [controlError, setControlError] = useState(false)
      const requestEpoch = useRef(0), actionRequest = useRef(null)
      const refresh = () => requestRefresh(value => value + 1)
      useEffect(() => {
        setControlPending(false); setControlError(false)
        return () => { actionRequest.current?.abort(); actionRequest.current = null; requestEpoch.current++ }
      }, [sessionId])
      async function control(action) {
        if (!canControl || actionRequest.current || !result?.execution || result.sessionId !== sessionId) return
        const abort = new AbortController(); actionRequest.current = abort
        requestEpoch.current++; setControlPending(true); setControlError(false)
        try {
          const response = await callControl(
            api,
            { sessionId, workflowId: result.execution.workflowId, action },
            AbortSignal.any([abort.signal, AbortSignal.timeout(15000)]),
            rpcMode,
          )
          if (abort.signal.aborted) return
          const parsed = response?.ok ? statusResult.safeParse(response.value) : null
          if (!parsed?.success || parsed.data.sessionId !== sessionId) throw new Error('Control failed')
          setResult({ ...parsed.data, busy: false, failed: false })
        } catch { if (!abort.signal.aborted) setControlError(true) }
        finally {
          if (actionRequest.current === abort) actionRequest.current = null
          if (!abort.signal.aborted) { setControlPending(false); refresh() }
        }
      }
      useEffect(() => {
        if (!canRead || !opened) return
        const controller = new AbortController()
        let timer
        async function refreshStatus() {
          if (actionRequest.current) { timer = setTimeout(refreshStatus, 500); return }
          const epoch = requestEpoch.current
          let keepPolling = running
          const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(8000)])
          setResult(value => ({
            ...(value?.sessionId === sessionId ? value : {}),
            sessionId, graph: value?.sessionId === sessionId ? value.graph : null,
            execution: value?.sessionId === sessionId ? value.execution : null,
            busy: true, failed: value?.sessionId === sessionId && value.failed, showLoading: false,
          }))
          // A quick empty lookup should never mount the dock. Keep a confirmed
          // absence through background polls, but still expose genuine failures.
          const reveal = setTimeout(() => {
            if (controller.signal.aborted || epoch !== requestEpoch.current) return
            setResult(value => value?.sessionId === sessionId && value.busy ? { ...value, showLoading: true } : value)
          }, 300)
          try {
            const response = await callStatus(api, sessionId, signal, rpcMode)
            if (controller.signal.aborted || epoch !== requestEpoch.current) return
            const parsed = response?.ok ? statusResult.safeParse(response.value) : null
            if (!parsed?.success || parsed.data.sessionId !== sessionId || parsed.data.status === 'unavailable' && !parsed.data.execution) throw new Error('Unavailable')
            keepPolling ||= Boolean(parsed.data.execution)
            setResult({ sessionId, status: parsed.data.status, graph: parsed.data.graph, execution: parsed.data.execution, busy: false, failed: parsed.data.status === 'unavailable' })
          } catch {
            if (controller.signal.aborted || epoch !== requestEpoch.current) return
            keepPolling = true
            setResult(value => ({ sessionId, graph: value?.sessionId === sessionId ? value.graph : null,
              execution: value?.sessionId === sessionId ? value.execution : null, busy: false, failed: true }))
          } finally {
            clearTimeout(reveal)
            if (keepPolling && !controller.signal.aborted) timer = setTimeout(refreshStatus, 2500)
          }
        }
        void refreshStatus()
        return () => { controller.abort(); clearTimeout(timer) }
      }, [canRead, opened, running, sessionId, refreshCount])
      if (!canRead || !opened) return null
      // Unknown initial state waits briefly; a known empty state remains hidden
      // while refreshing. A failed read is never treated as evidence of absence.
      if (result?.sessionId !== sessionId || !result.graph && !result.execution) {
        const current = result?.sessionId === sessionId ? result : null
        if (!current?.failed && (current?.status === 'empty' || !current?.showLoading)) return null
        return h('section', { className: 'tg-dock', style: { padding: 10 }, 'aria-label': t('title') },
          h('style', null, styles), h('strong', null, t('title')),
          h('p', { role: 'status' }, t(current?.failed ? 'unavailable' : 'loading')),
          current?.failed && h('button', { className: 'tg-control', type: 'button', disabled: current.busy, onClick: refresh }, t('retry')))
      }
      const executionProps = { execution: result.execution, t, pending: controlPending, failed: result.failed, allowed: canControl, control }
      if (!result.graph) return h('section', { className: 'tg-dock', style: { padding: 10 } }, h('style', null, styles),
        h('strong', null, t('planning')), h(ExecutionControls, executionProps),
        controlError && h('p', { role: 'alert' }, t('controlFailed')))
      return h(GraphPanel, { key: sessionId, graph: result.graph, t, busy: result.busy, failed: result.failed, refresh, executionProps, controlError })
    }
  }

  return {
    inject: ['slots', 'locale', 'remote'],
    async apply(ctx) {
      const rpcMode = detectClientRpcMode(ctx)
      const activeContribution = createRemoteContribution(z, rpcMode)
      ctx.effect(() => ctx.locale.register('projectTransactionGraph', locale))
      if (registerToolDisplay) {
        toolDisplay.register(ctx, 'transactionGraph.tools', graphToolNames)
        ctx.provide('transactionGraphToolDisplay', toolDisplay)
      }
      const unmount = await ctx.remote.$mount(activeContribution)
      ctx.effect(() => unmount)
      ctx.inject(['remote.transactionGraphView'], mounted => {
        const Dock = makeDock(mounted.remote.transactionGraphView, rpcMode)
        mounted.slots.inject('conversation.input.dock', () => mounted.slots.register({
          name: 'conversation.input.dock', id: 'project-transaction-graph', locale: 'projectTransactionGraph', order: 10,
        }, Dock))
      })
    },
  }
}

;
// SPDX-License-Identifier: GPL-3.0-only
const PERFORMANCE_EVENT = 'plugin:dsh-dynamic-context/performance-v1'
const PERFORMANCE_KEY = 'dynamicContextPerformance'
const zeroUsage = () => ({ uncachedInputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 })
const zeroStats = () => ({ turns: 0, steps: 0, llmMs: 0, toolMs: 0, ttftMs: 0, ttftSteps: 0, decodeMs: 0, decodeTokens: 0 })
const nonnegative = value => Number.isFinite(value) && value >= 0
function normalizeUsage(value, native = false) {
  if (!value) return null
  const input = native ? value.inputTokens : value.prompt_tokens, output = native ? value.outputTokens : value.completion_tokens
  const read = native ? value.cacheReadTokens ?? 0 : value.prompt_cache_hit_tokens ?? value.prompt_tokens_details?.cached_tokens ?? 0
  const write = native ? value.cacheWriteTokens ?? 0 : value.prompt_tokens_details?.cache_write_tokens ?? 0
  const uncached = native ? input : input - read - write
  if (![uncached, output, read, write].every(nonnegative)) return null
  return { uncachedInputTokens: uncached, outputTokens: output, cacheReadTokens: read, cacheWriteTokens: write }
}
function performanceView(samples) {
  const usage = zeroUsage(), stats = zeroStats(), groups = new Set()
  let latest, missingUsage = 0, requests = 0, running = 0
  for (const sample of Object.values(samples)) {
    if (sample.kind === 'tool') { stats.toolMs += sample.toolMs ?? 0; continue }
    if (sample.kind === 'aggregate') {
      for (const key of Object.keys(usage)) usage[key] += sample.usage?.[key] ?? 0
      for (const key of Object.keys(stats)) stats[key] += sample.stats?.[key] ?? 0
      requests += sample.requests ?? 0; missingUsage += sample.missingUsage ?? 0
      continue
    }
    if (!latest || sample.startedAt > latest.startedAt || sample.startedAt === latest.startedAt && sample.order > latest.order) latest = sample
    if (sample.kind === 'native-anchor') continue
    requests++; if (sample.state === 'running') running++
    if (sample.usage) for (const key of Object.keys(usage)) usage[key] += sample.usage[key]
    else if (sample.state !== 'running') missingUsage++
    if (sample.state === 'running') continue
    stats.steps++; if (sample.countsTurn !== false) groups.add(sample.group)
    if (nonnegative(sample.endedAt) && nonnegative(sample.startedAt)) {
      stats.llmMs += Math.max(0, sample.endedAt - sample.startedAt)
      if (nonnegative(sample.firstTokenAt) && sample.firstTokenAt >= sample.startedAt) {
        stats.ttftMs += sample.firstTokenAt - sample.startedAt; stats.ttftSteps++
        if (sample.usage && sample.endedAt > sample.firstTokenAt) {
          stats.decodeMs += sample.endedAt - sample.firstTokenAt; stats.decodeTokens += sample.usage.outputTokens
        }
      }
    }
  }
  stats.turns += groups.size
  const input = latest?.usage ? latest.usage.uncachedInputTokens + latest.usage.cacheReadTokens + latest.usage.cacheWriteTokens : latest?.inputTokens
  return { usage, stats, requests, running, missingUsage, current: latest ? {
    native: latest.kind === 'native-anchor', source: latest.source, startedAt: latest.startedAt,
    pressure: { ...(nonnegative(input) ? { pressureTokens: input, projectedTokens: input } : {}),
      ...(latest.contextWindow > 0 ? { contextWindow: latest.contextWindow } : {}) },
    ...(latest.breakdown ? { breakdown: latest.breakdown } : {}),
  } : null }
}
function performanceProjection(key, native, extra) {
  if (!extra) return native
  if (key === 'sessionStats' || key === 'tokenUsage') {
    const added = key === 'sessionStats' ? extra.stats : extra.usage
    return Object.fromEntries(Object.entries(added).map(([field, value]) => [field, (native?.[field] ?? 0) + value]))
  }
  if (extra.current && !extra.current.native) {
    if (key === 'contextPressure') return extra.current.pressure
    if (key === 'contextBreakdown') return extra.current.breakdown
  }
  return native
}

;
// SPDX-License-Identifier: GPL-3.0-only
;
;

function structuredLabel(text) {
  const raw = text.trim().replace(/^```(?:json)?\s*\n([\s\S]*?)\n```$/i, '$1').trim()
  let value
  try { value = JSON.parse(raw) } catch {
    return /^(?:\{\s*"|\[\s*(?:\{|\[|"|\d|true|false|null))/.test(raw) ? 'JSON 数据（生成中或格式待修正）' : null
  }
  if (!value || typeof value !== 'object') return null
  if (value.action === 'COMPLETE' && value.children) return '组级终审报告 · JSON'
  if (value.modifications && value.action === 'REVISE') return '分层蓝图修改报告 · JSON'
  if (value.title && value.achievements && value.verification) return '任务总结报告 · JSON'
  if (value.action === 'PAUSE') return '中断申请报告 · JSON'
  if (value.action === 'REWORK') return '返工申请报告 · JSON'
  if (value.executionReport || value.workHistory && value.results) return '执行报告 · JSON'
  if (value.taskGraph && value.contextGraph || value.proposal?.taskGraph) return '任务图与上下文图 · JSON'
  if (value.taskGraph || value.plan?.nodes) return '任务图 · JSON'
  if (value.contextGraph) return '上下文图 · JSON'
  if (value.changeReport || value.changes) return '图修改报告 · JSON'
  if (value.verdict) return '验收或复查结果 · JSON'
  if (value.outcome) return '执行处置报告 · JSON'
  if (value.edits) return '局部修改请求 · JSON'
  return '结构化数据 · JSON'
}
function structuredParts(text) {
  const full = structuredLabel(text)
  if (full) return [{ text, label: full }]
  const result = [], pattern = /```json\s*\n[\s\S]*?\n```/gi
  let offset = 0
  for (const match of text.matchAll(pattern)) {
    if (match.index > offset) result.push({ text: text.slice(offset, match.index) })
    result.push({ text: match[0], label: structuredLabel(match[0]) ?? 'JSON 数据（格式待修正）' })
    offset = match.index + match[0].length
  }
  if (offset < text.length) result.push({ text: text.slice(offset) })
  return result
}
function installNativePresentation(ctx, React, primitives) {
  const { createElement: h, useMemo } = React
  function withStatistics(Base) {
    return function StatisticsSource(props) {
      const nativeProjection = props.useProjection
      const useProjection = useMemo(() => (key, selector = value => value) => {
        const native = nativeProjection(key)
        const extra = nativeProjection(PERFORMANCE_KEY)
        const value = useMemo(() => performanceProjection(key, native, extra), [key, native, extra])
        return selector(value)
      }, [nativeProjection])
      return h(Base, { ...props, useProjection })
    }
  }
  function StructuredContent({ Base, props, block, label }) {
    const { expanded, toggle } = props.useDisclosure()
    const raw = block.text.trim()
    const fence = '`'.repeat(Math.max(3, ...[...raw.matchAll(/`+/g)].map(match => match[0].length + 1)))
    const text = /^```(?:json)?\s*\n/.test(raw) ? raw : fence + 'json\n' + block.text + '\n' + fence
    return h('div', { 'data-structured-content': label }, h(primitives.DisclosureRow, {
      title: label, open: expanded, expandable: true, expandOnRowClick: true, onToggle: toggle,
      children: expanded ? h(Base, { ...props, node: { ...props.node, data: { ...props.node.data, blocks: [{ ...block, text }] } } }) : undefined,
    }))
  }
  function CompactionContent({ Base, props, title }) {
    // Native disclosure state starts closed and retains the user's choice while
    // streaming. The native assistant still owns Markdown, copy and timestamps.
    const { expanded, toggle } = props.useDisclosure()
    return h('div', { 'data-context-compaction': 'result' }, h(primitives.DisclosureRow, {
      title, open: expanded, expandable: true, expandOnRowClick: true, onToggle: toggle,
      children: expanded ? h(Base, props) : undefined,
    }))
  }
  function withStructuredContent(Base) {
    return function StructuredAssistant(props) {
      const output = props.node.data.dynamicContextOutput
      if (output?.kind === 'compaction' && props.groupPart !== 'reasoning')
        return h(CompactionContent, { Base, props, title: output.title })
      const parts = props.node.data.blocks.flatMap(block => block.kind === 'text'
        ? structuredParts(block.text).map(part => ({ block: { ...block, text: part.text }, label: part.label })) : [{ block }])
      if (!parts.some(part => part.label) || props.groupPart === 'reasoning') return h(Base, props)
      return h(React.Fragment, null, ...parts.map((part, index) => part.label
        ? h(StructuredContent, { key: index, Base, props, ...part })
        : h(Base, { ...props, key: index, node: { ...props.node, data: { ...props.node.data, blocks: [part.block] } } })))
    }
  }
  const wrapped = new WeakMap()
  ctx.provide('dynamicContextPresentation', {
    component(slotKey, entry) {
      const statistics = slotKey === 'conversation.composer.bar' || slotKey === 'conversation.composer.dock' && ['activity', 'usage'].includes(entry.options.id)
      const structured = slotKey === 'conversation.chat.node' && entry.options.key === 'assistant-step'
      const flow = slotKey === 'conversation.chat.flow'
      if (!statistics && !structured && !flow) return entry.component
      if (!wrapped.has(entry)) wrapped.set(entry, flow ? completedLeafFlow(ctx, React, primitives, entry.component) : statistics ? withStatistics(entry.component) : withStructuredContent(entry.component))
      return wrapped.get(entry)
    },
  })
}

// Completed-leaf and role-step display folding; never edits persisted events.
const foldStages = {
  PREPLANNING: '预规划', EXECUTING: '执行', result_check: '结果验收',
  result_repair: '报告补正', result_work: '成果返工', plan_check: '计划复查',
  updater: '图更新', reviewer: '修改审计', compaction: '上下文压缩',
  blockage: '阻塞处理', blockage_audit: '中断审核', group_audit: '组级终审',
  unit_planner: '单元规划', unit_rebaseline: '单元重基线', unit_plan_audit: '规划审计', unit_audit: '单元终审', scope_plan: '本层计划复查', scope_update: '本层蓝图更新', scope_audit: '修改审计',
  scope_blockage: '分层阻塞处理', scope_pause: '中断审核', task_reporter: '任务报告',
  unit_router: '单元路由', baseline_audit: '基线审计', guidance_intake: '用户引导识别', guidance_router: '用户引导分派',
  progress_reporter: '阶段执行报告',
}
const leafStages = new Set(['EXECUTING', 'result_check', 'result_repair', 'result_work', 'compaction'])
function foldMetadata(workflowId, row) {
  return { workflowId, taskId: row.taskId, taskLabel: row.taskLabel,
    sessionId: row.sessionId, step: row.step, stage: row.stage, kind: row.kind, state: row.state }
}
function completedIndex(value, sessionId, previous) {
  const workflowId = value?.execution?.workflowId, graph = value?.graph
  if (value?.sessionId !== sessionId || value.status !== 'ready' || typeof workflowId !== 'string'
    || !Array.isArray(graph?.nodes) || !Number.isSafeInteger(graph.revision)
    || previous?.workflowId === workflowId && graph.revision < previous.revision) return null
  const leaves = new Map(graph.nodes.filter(n => n.kind === 'leaf' && n.status === 'COMPLETE'
    && !n.blocked && n.id !== graph.active?.nodeId).map(n => [n.id, n.label]))
  const signature = JSON.stringify([workflowId, graph.revision, [...leaves]])
  return previous?.signature === signature ? previous : { sessionId, workflowId, revision: graph.revision, leaves, signature }
}
const runKey = m => JSON.stringify([m.workflowId, m.taskId ?? null, m.stage, m.sessionId ?? null])
const stepKey = m => runKey(m) + ':' + m.step
const metaOf = (entry, nodes) => entry.kind === 'node' ? nodes.get(entry.key)?.data?.dynamicContextFold : null
const known = m => m && typeof m.workflowId === 'string' && foldStages[m.stage] && Number.isSafeInteger(m.step)
function count(entries, nodes) {
  const steps = new Set(), rows = new Set(); let errors = 0
  for (const e of entries) { const m = metaOf(e, nodes); rows.add(e.key); if (known(m)) steps.add(stepKey(m)); if (m?.state === 'error' || m?.state === 'interrupted') errors++ }
  return { steps: steps.size, rows: rows.size, errors }
}
// Preserve contiguous order. User messages, native groups and unrelated roles
// are hard boundaries; they can never be swallowed by a neighbouring leaf.
function foldPlan(entries, nodes, completed, { steps = true } = {}) {
  const latest = new Map()
  for (const e of entries) { const m = metaOf(e, nodes); if (known(m)) latest.set(runKey(m), m.step) }
  function phasePlan(list) {
    const parts = []
    for (const e of list) {
      const m = metaOf(e, nodes)
      const key = steps && known(m) && m.state === 'complete' && m.step !== latest.get(runKey(m)) ? runKey(m) : null
      const last = parts.at(-1)
      if (key && last?.type === 'steps' && last.run === key) last.entries.push(e)
      else if (key) parts.push({ type: 'steps', key: 'steps:' + e.key, run: key, title: foldStages[m.stage], taskLabel: m.taskLabel, entries: [e] })
      else if (last?.type === 'native') last.entries.push(e)
      else parts.push({ type: 'native', key: 'native:' + e.key, entries: [e] })
    }
    for (const p of parts) if (p.type === 'steps') Object.assign(p, count(p.entries, nodes))
    return parts
  }
  const outer = []
  for (const e of entries) {
    const m = metaOf(e, nodes)
    const key = known(m) && m.state !== 'running' && leafStages.has(m.stage)
      && m.workflowId === completed?.workflowId && completed.leaves.has(m.taskId) ? m.taskId : null
    const last = outer.at(-1)
    if (key && last?.type === 'leaf' && last.taskId === key) last.entries.push(e)
    else if (key) outer.push({ type: 'leaf', key: 'leaf:' + e.key, taskId: key,
      title: completed.leaves.get(key) || m.taskLabel || key, entries: [e] })
    else if (last?.type === 'unfolded') last.entries.push(e)
    else outer.push({ type: 'unfolded', entries: [e] })
  }
  return outer.flatMap(p => p.type === 'leaf'
    ? [{ ...p, ...count(p.entries, nodes), children: phasePlan(p.entries) }]
    : phasePlan(p.entries))
}
function foldStats(parts) {
  return parts.reduce((s, p) => {
    s.rawEntries += p.entries.length
    s.defaultEntries += p.type === 'native' ? p.entries.length : 1
    if (p.type !== 'native') { s.headers++; s.hiddenEntries += p.entries.length }
    if (p.type === 'leaf') s.leafSections++
    if (p.type === 'steps') s.stepSections++
    return s
  }, { rawEntries: 0, defaultEntries: 0, hiddenEntries: 0, headers: 0, leafSections: 0, stepSections: 0 })
}

function completedLeafFlow(ctx, React, primitives, Base) {
  const { createElement: h, useEffect, useMemo, useRef, useState } = React
  const empty = []
  // Keep the original ChatFlow for every native row, Markdown block and tool.
  // Only the final segment owns pending-input placement and the running footer.
  function Section({ part, props, quiet }) {
    const [open, setOpen] = useState(false)
    const title = part.type === 'leaf' ? `已完成叶任务 · ${part.title}`
      : `${part.title}${part.taskLabel ? ' · ' + part.taskLabel : ''} · 已结束的内部步骤`
    const detail = `${part.steps} 步 · ${part.rows} 条${part.errors ? ` · 含 ${part.errors} 条异常记录` : ''}`
    return h('section', { 'data-completed-fold': part.type, 'data-fold-key': part.key,
      'data-fold-open': String(open), 'data-fold-count': part.entries.length,
      style: { margin: '8px 0', border: '1px solid var(--border-color, #ffffff20)', borderRadius: 8, padding: '6px 10px' } },
      h(primitives.DisclosureRow, { title: title + ' · ' + detail, open, expandable: true,
        expandOnRowClick: true, onToggle: () => setOpen(v => !v),
        children: open ? h('div', { style: { padding: '4px 0' } },
          part.type === 'leaf' ? renderParts(part.children, props, quiet, false)
            : h(Base, { ...props, ...quiet, entries: part.entries })) : undefined }))
  }
  function renderParts(parts, props, quiet, owner) {
    const children = parts.map((p, i) => p.type === 'native'
      ? h(Base, { ...props, ...(!owner || i !== parts.length - 1 ? quiet : {}), key: p.key, entries: p.entries })
      : h(Section, { key: p.key, part: p, props, quiet }))
    if (owner && parts.at(-1)?.type !== 'native') children.push(h(Base, { ...props, key: 'flow-tail', entries: empty }))
    return children
  }
  return function CompletedLeafFlow(props) {
    const sessionId = props.sessionId
    const nodes = props.useChat(s => s.nodes)
    const [status, setStatus] = useState(null)
    const previous = useRef(null)
    const hasRecordedRows = useMemo(() => props.entries.some(e => known(metaOf(e, nodes))), [props.entries, nodes])
    useEffect(() => {
      previous.current = null
      if (!hasRecordedRows || !sessionId) return
      let cancelled = false, timer; const controller = new AbortController()
      async function refresh() {
        let index = null
        try {
          const api = ctx.get('remote.transactionGraphView')
          const result = await callStatus(
            api,
            sessionId,
            AbortSignal.any([controller.signal, AbortSignal.timeout(8000)]),
            detectClientRpcMode(ctx),
          )
          if (cancelled) return
          index = result?.ok ? completedIndex(result.value, sessionId, previous.current) : null
        } catch { if (cancelled) return }
        if (index) previous.current = index
        setStatus(s => s?.sessionId === sessionId && s.index === index ? s : { sessionId, index })
        if (!cancelled) timer = setTimeout(refresh, 2500)
      }
      void refresh()
      return () => { cancelled = true; controller.abort(); clearTimeout(timer) }
    }, [sessionId, hasRecordedRows])
    const quiet = useMemo(() => ({ pendingInputs: empty,
      useSession: selector => props.useSession(s => selector({ ...s, running: false })) }), [props.useSession])
    const index = status?.sessionId === sessionId ? status.index : null
    const parts = useMemo(() => foldPlan(props.entries, nodes, index), [props.entries, nodes, index])
    if (hasRecordedRows && sessionId && status?.sessionId !== sessionId)
      return h('p', { role: 'status' }, '正在整理已完成任务的显示…')
    return h(React.Fragment, null, ...renderParts(parts, props, quiet, true))
  }
}

;
// SPDX-License-Identifier: GPL-3.0-only
;
const preferenceFields = [
  { key: 'permissionMode', label: '执行权限', hint: '继承主会话；选定的上限不会扩大主会话授权。', choices: [['configured', '按配置'], ['auto', '继承'], ['read-only', '只读'], ['workspace-write', '工作区'], ['danger-full-access', '完整访问']] },
  { key: 'approvalPolicy', label: '工具批准', hint: '主会话的批准策略始终生效。', choices: [['configured', '按配置'], ['auto', '继承'], ['ask', '可询问'], ['never', '不询问']] },
  { key: 'reasoningEffort', label: '推理强度', hint: '自动继承主会话；明确强度仅适用于 DeepSeek 接口。', choices: [['configured', '按配置'], ['auto', '继承'], ['off', '关闭'], ['low', '低'], ['high', '高'], ['max', '最高']] },
  { key: 'contextWindow', label: '上下文窗口（token）', hint: '0 沿用配置文件；131072–1048576。同步原生压缩阈值，不改变模型实际容量。', min: 131072, max: 1048576, zero: true },
  { key: 'maxRequestsPerTask', label: '每角色额外请求次数上限', min: 1, max: 256, limit: true },
  { key: 'timeoutMs', label: '每角色额外超时（毫秒）', min: 10, max: 1800000, limit: true },
]
const configGroups = [
  { title: '安装与工作模式', fields: [
    configField('enabled', '启用动态上下文', 'boolean'),
    configField('supervision', '监督执行', 'boolean'), configField('supervisionContext', '监督输入', 'choice', { choices: ['reports','legacy'] }),
    configField('preplanningAcceptance', '预规划验收', 'boolean'), configField('unitFinalReport', '单元最终报告', 'boolean'),
    configField('exposeControlTools', '开放控制工具', 'boolean'), configField('interop.enabled', '任务图联动', 'boolean', { choices: ['true'], labels: ['必需'] }),
    configField('interop.workflowId', '宿主工作流 ID', 'text', { hint: '交互模式为各个会话生成独立 ID。' }),
  ] },
  { title: '单元与材料限制', fields: unitLimitFields },
  { title: '工作目录与存储', fields: [
    configField('projectRoot', '项目根目录'), configField('storageRoot', '私有存储根目录'), configField('directory', '工作流数据目录'),
    configField('storageFormat', '新实例存储格式', 'choice', { choices: ['auto', 'sqlite', 'files'] }),
  ] },
  { title: '模型与 API 连接', fields: [
    configField('provider', '模型提供方'), configField('model', '模型 ID'),
    configField('transport', '请求通道', 'choice', { choices: ['direct', 'native-guarded'] }),
    configField('direct.endpoint', 'API 地址'), configField('direct.api', 'API 类型', 'choice', { choices: ['deepseek', 'openai-compatible'] }),
    configField('direct.protocol', '请求协议', 'choice', { choices: ['auto', 'messages', 'chat-completions'] }),
    configField('direct.auth', '认证方式', 'choice', { choices: ['deepseek-account', 'api-key'] }),
    configField('direct.apiKeyEnv', '凭据名称', 'text', {hint:'填写 DSH 凭据引用或环境变量名。密钥在 DSH 凭据设置中管理。'}),
    configField('direct.thinking', '模型思考设置', 'json', { hint: '{"type":"enabled"} 或 {"type":"disabled"}。' }),
    configField('direct.reasoningEffort', '模型推理强度', 'choice', { choices: ['auto','off','low','high','max'] }),
    configField('direct.responseModelAliases', '响应模型别名列表', 'json'),
    ...Object.entries({ temperature: '温度', top_p: '累积概率', top_k: '候选数', min_p: '最小概率', repeat_penalty: '重复惩罚',
      repeat_last_n: '重复检测长度', presence_penalty: '出现惩罚', frequency_penalty: '频率惩罚', seed: '随机种子' })
      .map(([key, label]) => configField('direct.generation.' + key, label, ['seed','top_k','repeat_last_n'].includes(key) ? 'integer' : 'number')),
  ] },
  { title: '执行、压缩与恢复', fields: [
    configField('systemPrompt', '固定系统提示', 'multiline'), configField('allowedTools', '允许的工具 ID 列表', 'json'),
    configField('maxInputTokens', '输入 token 预算', 'integer'), configField('maxOutputTokens', '输出 token 预算', 'integer'),
    ...[['maxRequestsPerTask','每角色请求次数'], ['timeoutMs','每角色超时（毫秒）'], ['direct.maxRequestBytes','请求字节限制'],
      ['direct.maxResponseBytes','响应字节限制']].map(([key, label]) => configField(key, label, 'integer', { nullable: true, hint: 'null 表示不额外限制。' })),
    configField('direct.streamIdleTimeoutMs', '流式响应空闲超时（毫秒）', 'integer'),
    configField('direct.durable', '持久化检查点', 'boolean'), configField('direct.tracePayloads', '请求记录方式', 'choice', { choices: ['references','inline'] }),
    configField('direct.reserveFinalReport','预留最终报告请求','boolean'), configField('direct.contextWindow','上下文窗口（token）','integer'),
    configField('direct.compaction','压缩策略与参数','json', {hint:'原生策略使用 strategy、contextWindow。字符策略使用 triggerCharacters、retainRecentExchanges、maxCompactions、maxCheckpointCharacters。null 关闭。'}),
    configField('direct.agentlessTools','无执行身份时允许的工具 ID','json'),
    configField('revision.maxOutputTokens','蓝图修订输出 token 数','integer'), configField('revision.policy.objective','蓝图修订目标','multiline'),
    configField('revision.policy.requirements','蓝图修订要求','json',{hint:'每条要求填写 id 和 text。交互工作流会采用用户任务的验收要求。'}),
  ] },
  { title: '执行环境与工具', fields: [
    ...[['modules','原生模块'], ['registeredTools','额外注册的工具 ID'], ['planReadTools','Plan 中允许读取的额外工具'],
      ['skills','允许的 Skill'], ['requiredSkills','必需的 Skill'], ['privateReadRoots','私有只读根目录'], ['toolContextSources','工具上下文来源']]
      .map(([key,label]) => configField('direct.runtime.' + key, label, 'json')),
    ...[['instructions','装载工作区指令'], ['plan','Plan 只读模式'], ['protectPrivatePaths','保护私有路径'], ['nativeRequestControls','原生请求控制']]
      .map(([key,label]) => configField('direct.runtime.' + key, label, 'boolean')),
    configField('direct.runtime.cwd','执行工作目录'), configField('direct.runtime.timeZone','时区'),
    configField('direct.runtime.instructionHomes','指令目录','json',{hint:'包含绝对路径 dshHome 与 agentsHome。'}),
    configField('direct.runtime.sandboxMode','执行权限上限','choice',{choices:['auto','read-only','workspace-write','danger-full-access']}),
    configField('direct.runtime.approvalPolicy','批准策略','choice',{choices:['auto','never','ask']}),
  ] },
  { title: '角色、Skill、工具与报错策略', fields: [
    configField('workflowFlows.scripts','五类运行流的 .mjs 路径（含根合同入口 enterRoot）','json'),
    configField('workflowFlows.legacyScriptRecovery','旧版静态脚本恢复归档（按工作流和调用 ID）','json'),
    configField('workflowFlows.deadlineMs','动态流程询问期限（毫秒）','integer',{min:1}),
    configField('rolePolicyFile','角色策略文件路径'), configField('rolePolicy.version','角色策略格式版本','integer',{min:1,max:1}),
    ...[['types','角色分类'],['roles','角色定义'],['activation','角色启用状态'],['modelBackends','命名模型及 API 后端'],['roleModels','各角色的模型后端'],['roleStrategies','各角色的工具白／黑名单策略'],
      ['skills','角色预装 Skill 登记'],['roleTools','按 DSH 工具 ID、操作和优先级登记']]
      .map(([key,label]) => configField('rolePolicy.' + key,label,'json')),
    configField('rolePolicy.toolErrors.mode','工具报错转交策略','choice',{choices:['blacklist','whitelist']}),
    configField('rolePolicy.toolErrors.includeDefaults','包含内置错误规则','boolean'), configField('rolePolicy.toolErrors.rules','错误类型、工具与转交规则','json'),
  ] },
  { title: '可选配置段', fields: [
    configField('direct.runtime', '完整执行环境配置', 'json', {hint:'可整段设置，null 关闭原生执行身份。'}),
    configField('revision', '完整蓝图修订配置', 'json', {hint:'可整段设置，null 清除修订配置；已启用监督时需要修订策略。'}),
    configField('direct', '完整 Direct 配置', 'json', {hint:'用于切换通道或整段替换；宿主对完整配置做一致性校验。'}),
  ] },
  { title: '新工作流偏好覆盖', fields: preferenceFields.map(f => configField('preferences.' + f.key, f.label, f.choices ? 'choice' : 'integer', {
    hint: f.hint, ...(f.choices ? { choices: f.choices.map(o => o[0]), labels: f.choices.map(o => o[1]) } : {}),
  })) },
]

function installPreferenceSettings(ctx, React, primitives) {
  installConfigCard(ctx, React, primitives, { id: 'dsh-unitflow', title:'UnitFlow 单元工作流', en:'UnitFlow', order:55, groups:configGroups,
    description:'新会话使用 /task-graph 进入完整单元流程。单元总数和新任务偏好可以即时保存。修改后端、策略或存储等部署项时，DSH 会重新装载插件。' })
}

;
// SPDX-License-Identifier: GPL-3.0-only
// Keys are the original wire IDs, including historical tools shown in replay.
const dynamicToolNames = {
  dynamic_context_route_task: ['路由任务请求', 'Route task request'],
  dynamic_context_select_mode: ['选择任务图模式', 'Select task graph mode'],
  dynamic_context_graph_status: ['检查任务图与上下文图', 'Check task and context graphs'],
  dynamic_context_status: ['查看工作流状态', 'Read workflow status'],
  dynamic_context_recover_graphs: ['恢复任务图与上下文图', 'Recover task and context graphs'],
  dynamic_context_revise: ['修订任务图与上下文图', 'Revise task and context graphs'],
  dynamic_context_continue_supervision: ['继续监督流程', 'Continue workflow supervision'],
  dynamic_context_run_next: ['执行下一单元', 'Run next unit'],
  dynamic_context_pause: ['暂停执行', 'Pause execution'],
  dynamic_context_resume: ['恢复执行', 'Resume execution'],
  dynamic_context_reconcile: ['核对中断的执行尝试', 'Reconcile interrupted attempt'],
  dynamic_context_maintenance: ['维护工作流存储', 'Maintain workflow storage'],
  dynamic_context_workflow: ['管理任务图工作流', 'Manage task graph workflow'],
  dynamic_context_set_rule_tree: ['设置前序规则树', 'Set prerequisite rule tree'],
  dynamic_context_set_rule: ['编辑单条前序规则', 'Edit a prerequisite rule'],
  dynamic_context_set_named_rule: ['编写含命名片段的前序规则', 'Define a prerequisite rule with named parts'],
  dynamic_context_edit_rule_part: ['编辑前序规则片段', 'Edit prerequisite rule fragment'],
  dynamic_context_read_rules: ['读取前序规则', 'Read prerequisite rules'],
  dynamic_context_manage_rules: ['管理前序规则草稿', 'Manage prerequisite rule drafts'],
  dynamic_context_submit: ['提交任务图与上下文图', 'Submit task and context graphs'],
  dynamic_context_planning_history: ['查阅规划历史', 'Read planning history'],
  dynamic_task_status: ['查看当前任务状态', 'Read current task status'],
  dynamic_context_source_read: ['读取已绑定的原始证据', 'Read bound source evidence'],
  dynamic_context_source_search: ['检索已绑定的原始证据', 'Search bound source evidence'],
  dynamic_context_shared_read: ['读取共享事实', 'Read shared facts'],
  dynamic_context_shared_update: ['更新共享事实', 'Update shared facts'],
  dynamic_context_directory_snapshot: ['获取目录快照', 'Capture directory snapshot'],
  dynamic_context_generate_report: ['生成报告草稿', 'Generate report draft'],
  dynamic_context_read_report: ['读取报告草稿', 'Read report draft'],
  dynamic_context_rewrite_report: ['修订报告草稿', 'Revise report draft'],
  dynamic_context_submit_report: ['提交报告', 'Submit report'],
  dynamic_context_read_evidence: ['读取角色证据', 'Read role evidence'],
  dynamic_context_search_evidence: ['检索角色证据', 'Search role evidence'],
  dynamic_context_select_receipt: ['选择执行回执', 'Select execution receipt'],
  dynamic_context_blockage_reports: ['列出工作流报告', 'List workflow reports'],
  dynamic_context_blockage_shared: ['查阅共享事实及历史', 'Inspect shared facts and history'],
  dynamic_context_blockage_topology: ['查看任务图拓扑', 'Inspect task graph topology'],
  dynamic_context_blockage_history: ['查阅工作流决策历史', 'Read workflow decision history'],
  dynamic_context_blockage_report: ['读取工作流报告原文', 'Read original workflow report'],
  dynamic_context_blockage_trace: ['查阅单元执行轨迹', 'Inspect unit execution trace'],
  dynamic_context_workspace_list: ['列出工作区目录内容', 'List workspace directory contents'],
  dynamic_context_workspace_read: ['核验并读取工作区文件', 'Verify and read workspace file'],
  dynamic_context_workspace_zip: ['检查工作区 ZIP 归档', 'Inspect workspace ZIP archive'],
}

;
// SPDX-License-Identifier: GPL-3.0-only
// Unified DSH web client for dsh-unitflow: registers the merged graph panel,
// execution chat/trajectory projections, native presentation enhancements,
// settings card, and tool display names once without duplicate UI registrations.
;
;
;
;
;
;
;

const DISPLAY_EVENT = 'plugin:dsh-dynamic-context/execution-display-v1'
const stages = {
  PREPLANNING: '预规划', EXECUTING: '叶执行', result_check: '结果验收', result_repair: '报告补正', result_work: '成果返工',
  plan_check: '计划复查', updater: '图更新', reviewer: '修改审计', compaction: '上下文压缩',
  blockage: '阻塞处理', blockage_audit: '中断审核', group_audit: '组级终审', unit_planner: '单元规划',
  unit_rebaseline: '单元重基线', unit_plan_audit: '规划审计', unit_audit: '单元终审', scope_plan: '本层计划复查',
  scope_update: '本层蓝图更新', scope_audit: '修改审计', scope_blockage: '分层阻塞处理', scope_pause: '中断审核',
  task_reporter: '任务报告', progress_reporter: '阶段执行报告', unit_router: '单元路由', baseline_audit: '基线审计',
  guidance_intake: '用户引导识别', guidance_router: '用户引导分派',
}
const escapeMarkdown = text => String(text).replace(/[\\`*_{}\[\]()#+.!<>]/g, '\\$&')

function executionChatDefinition(PartialArguments) {
  const start = match => ({
    row: match.event.data.row,
    text: match.event.data.text,
    workflowId: match.event.data.workflowId,
    native: match.event.data.native,
    missingPrefix: match.event.data.offset > 0,
    seq: match.event.seq,
  })
  return {
    kind: 'dynamic-context-execution',
    target: 'chat',
    match: event => event.type === DISPLAY_EVENT && event.data?.version === 1 && typeof event.data.row?.id === 'string'
      ? { id: event.data.workflowId + ':' + event.data.row.id, role: 'start' }
      : null,
    start: (_context, match) => start(match),
    update: (context, match) => {
      const data = match.event.data
      const previous = context.state
      if (data.row.revision <= previous.row.revision) return previous
      if (data.reset) return { ...start(match), seq: previous.seq }
      return {
        ...previous,
        row: data.row,
        native: data.native ?? previous.native,
        missingPrefix: previous.missingPrefix || data.offset !== previous.row.bytes,
        text: previous.text + data.text,
      }
    },
    buildViewNode: context => {
      const { row, text, native, missingPrefix, seq } = context.state
      if (row.kind === 'tool_input') return null
      const dynamicContextFold = foldMetadata(context.state.workflowId, row)
      const location = context.start?.location ?? { kind: 'session' }
      const turn = location.turn?.turn ?? 0
      const base = {
        key: context.key, id: context.id, target: 'chat', anchorSeq: seq,
        location, visibility: 'visible', groupTree: 'turn',
      }
      if (row.kind === 'tool' && native) {
        const head = {
          callId: native.callId ?? row.id,
          name: native.name ?? row.title,
          turn,
          step: row.step,
          time: Date.parse(row.at),
          subCalls: [],
          args: PartialArguments.fromText(native.argsRaw ?? '{}'),
        }
        const root = row.state === 'running'
          ? { ...head, phase: 'start', argsRaw: native.argsRaw ?? '{}' }
          : {
              ...head,
              kind: 'tool-result',
              seq,
              call: { name: head.name, argsRaw: native.argsRaw ?? '{}' },
              callTime: Date.parse(row.at),
              content: native.content ?? [{ type: 'text', text: '执行中断；没有最终工具回执，不能视为成功。' }],
              ...(native.meta === undefined ? {} : { meta: native.meta }),
              isError: native.isError || row.state === 'error' || row.state === 'interrupted',
              ...(native.error ? { error: native.error } : {}),
            }
        return { ...base, kind: 'tool-call', data: { root, dynamicContextFold } }
      }
      const label = `后台执行 · ${stages[row.stage] ?? row.stage}${row.taskLabel ? ' · ' + row.taskLabel : ''} · 第 ${row.step} 步`
      const body = row.kind === 'model'
        ? `_${escapeMarkdown(label)}_`
        : (missingPrefix ? '〔当前历史窗口中的输出片段〕\n' : '') + text
      return {
        ...base,
        kind: 'assistant-step',
        data: {
          dynamicContextFold,
          turn,
          step: row.step,
          time: Date.parse(row.at),
          status: row.state === 'running' ? 'running' : row.state === 'interrupted' ? 'interrupted' : 'settled',
          ...(row.stage === 'compaction' && row.kind === 'message'
            ? {
                dynamicContextOutput: {
                  kind: 'compaction',
                  title: '上下文压缩结果'
                    + ({ running: '（生成中）', interrupted: '（已中断）', error: '（失败）' }[row.state] ?? '')
                    + ` · 第 ${row.step} 步`,
                },
              }
            : {}),
          blocks: [{ kind: row.kind === 'reasoning' ? 'reasoning' : 'text', text: body }],
        },
      }
    },
  }
}

function createUnitFlowClient(PartialArguments, React, zOrPrimitives, maybePrimitives) {
  // Support both 4-arg (PartialArguments, React, z, primitives) and legacy 3-arg (PartialArguments, React, primitives).
  const hasZod = maybePrimitives !== undefined || typeof zOrPrimitives?.object === 'function'
  const z = hasZod ? zOrPrimitives : undefined
  const primitives = hasZod ? maybePrimitives : zOrPrimitives

  const chat = executionChatDefinition(PartialArguments)
  const trajectory = {
    ...chat,
    kind: 'dynamic-context-execution-tool',
    target: 'trajectory',
    match: event => event.data?.row?.kind === 'tool' ? chat.match(event) : null,
    buildViewNode: context => {
      const node = chat.buildViewNode(context)
      return node?.kind === 'tool-call'
        ? { ...node, target: 'trajectory', kind: context.kind, data: { kind: 'tool', root: node.data.root } }
        : null
    },
  }

  return {
    inject: ['uiConversation', 'slots'],
    apply(ctx) {
      ctx.uiConversation.events.register(chat)
      ctx.uiConversation.events.register(trajectory)

      const toolDisplay = React && primitives ? createWorkflowToolDisplay(React, primitives) : null
      if (toolDisplay) {
        if (!ctx.get?.('transactionGraphToolDisplay')) {
          ctx.provide('transactionGraphToolDisplay', toolDisplay)
        }
        ctx.inject(['locale'], scoped => {
          toolDisplay.register(scoped, 'transactionGraph.tools', graphToolNames)
          toolDisplay.register(scoped, 'dynamicContext.tools', dynamicToolNames)
        })
      }

      if (React && z && primitives) {
        const graphPlugin = createClientPlugin(
          React,
          z,
          createRemoteContribution,
          graphPresentation,
          branchLayout,
          primitives,
          { toolDisplay, registerToolDisplay: false },
        )
        ctx.inject(['locale', 'remote'], scoped => graphPlugin.apply(scoped))
      }

      if (React && primitives) {
        installNativePresentation(ctx, React, primitives)
        installPreferenceSettings(ctx, React, primitives)
      }
    },
  }
}

const createExecutionClient = createUnitFlowClient

const __zod = require("zod");
return createUnitFlowClient(PartialArguments, require("react"), __zod?.z ?? __zod, require("@deepseek-ai/dsh-client-ui-primitives"));
}});
