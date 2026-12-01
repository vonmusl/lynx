# Config

**The configuration lynx is handed: typed structures with recommended defaults, and their TOML form.**

---

## 💡 About

🧩 lynx reads no configuration on its own (spec 005). `Options` are the endpoint's — listen address, application protocol and versions, the hybrid's group number, limits, windows, the opening and idle times, the public table, the port mapping, the prefix octet addresses are named under, and the lookup among nodes — on, with no peer named, 32 links and a 5 s deadline ([lookup.md](lookup.md)) —, each with a recommended default; `Config` adds what has none: the identity's key and chain, and the whitelist. A configuration is validated whole before any of it is used.

📝 With the `toml` feature, `Config::from_toml` reads the same structures from text the application hands it, opening no file: the identity key as PEM, the chain's links, the authorities and the blacklist's keys as hexadecimal text. An unknown key, a value of the wrong type or malformed text is refused, naming where. The full form is in `specs/004-transport/features/001-transfer-layer/contracts/config.md`.
