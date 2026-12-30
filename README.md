# portrait-source-check (Clojure)

Zero-dependency Clojure library for inspecting binary portrait image headers (PNG, JPEG, WebP, GIF) and validating public visual-search destination URLs.

Maintained by the [Face Lookup](https://facelookup.net/) team to share lightweight offline conventions for authorized portrait preflight checks and source-link auditing. Similarity scores never confirm identity on their own.

## Dependency

In `deps.edn`:

```clojure
{:deps {net.clojars.facelookup/portrait-source-check {:mvn/version "0.1.0"}}}
```

## Quick Start

```clojure
(require '[portrait-source-check.core :as psc])

(psc/normalize-public-url "https://EXAMPLE.org/p/1?utm_source=demo&id=7#top")
;; => {:url "https://example.org/p/1?id=7", :host "example.org"}

(psc/classify-match {:similarity 0.91
                     :source-url "https://example.org/p/1"
                     :thumbnail-ok true
                     :http-status 200})
;; => {:state :verifiable, ...}
```

## License

MIT
