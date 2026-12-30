(ns portrait-source-check.core
  "Zero-dependency Clojure utilities for inspecting binary portrait image headers
   and auditing public visual-search destination URLs.

   Maintained by the Face Lookup (https://facelookup.net/) team. All utilities run
   locally on file headers and URL syntax only; similarity scores never confirm identity."
  (:require [clojure.string :as str])
  (:import [java.net URI]))

(def ^:private tracking-params
  #{"utm_source" "utm_medium" "utm_campaign" "utm_term" "utm_content"
    "fbclid" "gclid" "ref"})

(defn- u8 [^bytes bs idx]
  (bit-and (int (aget bs idx)) 0xff))

(defn- u16-be [^bytes bs off]
  (bit-or (bit-shift-left (u8 bs off) 8) (u8 bs (inc off))))

(defn- u16-le [^bytes bs off]
  (bit-or (u8 bs off) (bit-shift-left (u8 bs (inc off)) 8)))

(defn- u32-be [^bytes bs off]
  (bit-or (bit-shift-left (long (u8 bs off)) 24)
          (bit-shift-left (long (u8 bs (+ off 1))) 16)
          (bit-shift-left (long (u8 bs (+ off 2))) 8)
          (long (u8 bs (+ off 3)))))

(defn- u32-le [^bytes bs off]
  (bit-or (long (u8 bs off))
          (bit-shift-left (long (u8 bs (+ off 1))) 8)
          (bit-shift-left (long (u8 bs (+ off 2))) 16)
          (bit-shift-left (long (u8 bs (+ off 3))) 24)))

(defn- ascii-at [^bytes bs off len]
  (String. bs (int off) (int len) "US-ASCII"))

(defn inspect-image-header
  "Parse image format and pixel dimensions from PNG, JPEG, WebP, or GIF header bytes.
   Throws ex-info on empty, truncated, corrupt, or unsupported byte arrays."
  [^bytes bs]
  (when (or (nil? bs) (zero? (alength bs)))
    (throw (ex-info "image byte buffer is empty" {:reason :empty})))
  (let [n (alength bs)]
    (cond
      ;; PNG
      (and (>= n 8)
           (= (u8 bs 0) 0x89) (= (u8 bs 1) 0x50) (= (u8 bs 2) 0x4e) (= (u8 bs 3) 0x47)
           (= (u8 bs 4) 0x0d) (= (u8 bs 5) 0x0a) (= (u8 bs 6) 0x1a) (= (u8 bs 7) 0x0a))
      (do
        (when (or (< n 24) (not= (ascii-at bs 12 4) "IHDR"))
          (throw (ex-info "truncated PNG header" {:reason :truncated})))
        (let [w (u32-be bs 16)
              h (u32-be bs 20)]
          (when (or (<= w 0) (<= h 0))
            (throw (ex-info "PNG dimensions must be positive" {:width w :height h})))
          {:format :png :width w :height h}))

      ;; GIF
      (and (>= n 6) (#{"GIF87a" "GIF89a"} (ascii-at bs 0 6)))
      (do
        (when (< n 10)
          (throw (ex-info "truncated GIF header" {:reason :truncated})))
        (let [w (u16-le bs 6)
              h (u16-le bs 8)]
          (when (or (<= w 0) (<= h 0))
            (throw (ex-info "GIF dimensions must be positive" {:width w :height h})))
          {:format :gif :width w :height h}))

      ;; WebP
      (and (>= n 4) (= (ascii-at bs 0 4) "RIFF"))
      (do
        (when (or (< n 16) (not= (ascii-at bs 8 4) "WEBP"))
          (throw (ex-info "truncated WebP header" {:reason :truncated})))
        (let [chunk (ascii-at bs 12 4)]
          (case chunk
            "VP8X" (do
                     (when (< n 30) (throw (ex-info "truncated WebP VP8X header" {:reason :truncated})))
                     {:format :webp
                      :width (inc (bit-or (u8 bs 24) (bit-shift-left (u8 bs 25) 8) (bit-shift-left (u8 bs 26) 16)))
                      :height (inc (bit-or (u8 bs 27) (bit-shift-left (u8 bs 28) 8) (bit-shift-left (u8 bs 29) 16)))})
            "VP8 " (do
                     (when (or (< n 30) (not= (u8 bs 23) 0x9d) (not= (u8 bs 24) 0x01) (not= (u8 bs 25) 0x2a))
                       (throw (ex-info "truncated WebP VP8 header" {:reason :truncated})))
                     (let [w (bit-and (u16-le bs 26) 0x3fff)
                           h (bit-and (u16-le bs 28) 0x3fff)]
                       (when (or (<= w 0) (<= h 0))
                         (throw (ex-info "WebP VP8 dimensions must be positive" {:width w :height h})))
                       {:format :webp :width w :height h}))
            "VP8L" (do
                     (when (or (< n 25) (not= (u8 bs 20) 0x2f))
                       (throw (ex-info "truncated WebP VP8L header" {:reason :truncated})))
                     (let [bits (u32-le bs 21)]
                       {:format :webp
                        :width (inc (bit-and bits 0x3fff))
                        :height (inc (bit-and (unsigned-bit-shift-right bits 14) 0x3fff))}))
            (throw (ex-info "unsupported WebP chunk" {:chunk chunk})))))

      ;; JPEG
      (and (>= n 2) (= (u8 bs 0) 0xff) (= (u8 bs 1) 0xd8))
      (loop [i 2]
        (if (>= (inc i) n)
          (throw (ex-info "truncated JPEG header without SOF marker" {:reason :truncated}))
          (do
            (when (not= (u8 bs i) 0xff)
              (throw (ex-info "corrupt JPEG marker stream" {:offset i})))
            (let [j (loop [k i] (if (and (< k n) (= (u8 bs k) 0xff)) (recur (inc k)) k))]
              (when (>= j n)
                (throw (ex-info "truncated JPEG header without SOF marker" {:reason :truncated})))
              (let [marker (u8 bs j)
                    pos (inc j)]
                (cond
                  (#{0xd9 0xda} marker)
                  (throw (ex-info "truncated JPEG header without SOF marker" {:reason :truncated}))

                  (or (<= 0xd0 marker 0xd8) (= marker 0x01))
                  (recur pos)

                  :else
                  (do
                    (when (> (+ pos 2) n)
                      (throw (ex-info "truncated JPEG segment" {:offset pos})))
                    (let [seg-len (u16-be bs pos)]
                      (when (or (< seg-len 2) (> (+ pos seg-len) n))
                        (throw (ex-info "truncated JPEG segment length" {:length seg-len})))
                      (if (#{0xc0 0xc1 0xc2 0xc3 0xc5 0xc6 0xc7 0xc9 0xca 0xcb 0xcd 0xce 0xcf} marker)
                        (do
                          (when (< seg-len 7)
                            (throw (ex-info "truncated JPEG SOF segment" {:length seg-len})))
                          (let [h (u16-be bs (+ pos 3))
                                w (u16-be bs (+ pos 5))]
                            (when (or (<= w 0) (<= h 0))
                              (throw (ex-info "JPEG dimensions must be positive" {:width w :height h})))
                            {:format :jpeg :width w :height h}))
                        (recur (+ pos seg-len)))))))))))

      :else
      (throw (ex-info "unsupported or unrecognized image signature" {:reason :unsupported})))))

(defn- private-or-local-host? [host]
  (let [h (str/replace (str/lower-case (or host "")) #"\.+$" "")]
    (or (str/blank? h)
        (= h "localhost")
        (str/ends-with? h ".local")
        (str/starts-with? h "127.")
        (str/starts-with? h "10.")
        (str/starts-with? h "192.168.")
        (str/starts-with? h "169.254.")
        (str/starts-with? h "0.")
        (= h "::1")
        (str/starts-with? h "[")
        (not (str/includes? h "."))
        (boolean
          (when-let [[_ second] (re-matches #"172\.(\d+)\.\d+\.\d+" h)]
            (<= 16 (Long/parseLong second) 31))))))

(defn normalize-public-url
  "Validate and normalize a public HTTP(S) URL, stripping tracking query params and fragments."
  [raw-url]
  (let [trimmed (str/trim (or raw-url ""))]
    (when (str/blank? trimmed)
      (throw (ex-info "URL must not be empty" {:url raw-url})))
    (let [uri (try (URI. trimmed)
                   (catch Exception _
                     (throw (ex-info "invalid URL syntax" {:url trimmed}))))
          scheme (some-> (.getScheme uri) str/lower-case)
          host (some-> (.getHost uri) str/lower-case)]
      (when-not (#{"http" "https"} scheme)
        (throw (ex-info "only http and https URLs are supported" {:scheme scheme})))
      (when (or (str/blank? host) (.getUserInfo uri))
        (throw (ex-info "URL must include a clean public hostname" {:url trimmed})))
      (when (private-or-local-host? host)
        (throw (ex-info "private or local hosts are not public web sources" {:host host})))
      (let [port (.getPort uri)
            default-port? (or (neg? port)
                              (and (= scheme "http") (= port 80))
                              (and (= scheme "https") (= port 443)))
            netloc (if default-port? host (str host ":" port))
            path (let [p (.getRawPath uri)] (if (str/blank? p) "/" p))
            raw-query (.getRawQuery uri)
            kept-query (when-not (str/blank? raw-query)
                         (->> (str/split raw-query #"&")
                              (remove str/blank?)
                              (remove (fn [pair]
                                        (let [k (first (str/split pair #"=" 2))]
                                          (contains? tracking-params (str/lower-case k)))))
                              (str/join "&")))
            out-url (str scheme "://" netloc path (when-not (str/blank? kept-query) (str "?" kept-query)))]
        {:url out-url :host host}))))

(defn classify-match
  "Classify a visual-search match map {:similarity :source-url :thumbnail-ok :http-status}."
  [{:keys [similarity source-url thumbnail-ok http-status]
    :or {thumbnail-ok true}}]
  (when (or (not (number? similarity))
            (Double/isNaN (double similarity))
            (Double/isInfinite (double similarity))
            (< similarity 0.0)
            (> similarity 1.0))
    (throw (ex-info "similarity must be finite and between 0.0 and 1.0" {:similarity similarity})))
  (when (and (some? http-status) (or (not (integer? http-status)) (< http-status 100) (> http-status 599)))
    (throw (ex-info "http-status must be between 100 and 599" {:http-status http-status})))
  (let [trimmed (str/trim (or source-url ""))]
    (if (str/blank? trimmed)
      (if thumbnail-ok
        {:state :thumbnail-only :similarity similarity :normalized-url nil :host nil
         :note "no source URL available; thumbnail alone does not verify page context"}
        {:state :unreachable :similarity similarity :normalized-url nil :host nil
         :note "neither thumbnail nor source URL is available"})
      (let [{:keys [url host]} (normalize-public-url trimmed)]
        (cond
          (and (some? http-status) (>= http-status 400))
          {:state :unreachable :similarity similarity :normalized-url url :host host
           :note (str "source URL returned HTTP " http-status)}

          thumbnail-ok
          {:state :verifiable :similarity similarity :normalized-url url :host host
           :note "public source URL available for manual context inspection"}

          :else
          {:state :source-only :similarity similarity :normalized-url url :host host
           :note "thumbnail unavailable; inspect public source URL directly"})))))
