# Membership

**Whom an endpoint admits, in which group, and whom it shuts out: two plain lists.**

---

## 💡 About

📋 The **whitelist** is an ordered list of groups, each an authority's public key, a depth and a name; a peer is admitted into the first group its chain fits, for the key its handshake proved ([chain.md](chain.md)). The **blacklist** is a list of keys: a peer whose path holds one — its own key, or a key that signed on its path — is refused, so blocking an anchor shuts out everything it signed (spec 003).

🔁 Both lists change while connections are open. Every change judges every open connection again at once: the one no longer admitted is closed as revoked, the one whose group changed is told its new group.

🤝 lynx neither signs, checks nor orders the lists: where they come from, and how securely, is the application's.
