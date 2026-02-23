;; ========== CONSTANTS ==========

(define-constant CONTRACT-OWNER        tx-sender)
(define-constant ERR-NOT-OWNER         (err u100))
(define-constant ERR-ALREADY-REGISTERED (err u101))
(define-constant ERR-NOT-REGISTERED    (err u102))
(define-constant ERR-NOT-VERIFIER      (err u103))
(define-constant ERR-ALREADY-VERIFIER  (err u104))
(define-constant ERR-CLAIM-EXISTS      (err u105))
(define-constant ERR-CLAIM-NOT-FOUND   (err u106))
(define-constant ERR-CLAIM-EXPIRED     (err u107))
(define-constant ERR-INVALID-EXPIRY    (err u108))
(define-constant MIN-EXPIRY-BLOCKS     u144)       ;; minimum ~1 day

;; ========== DATA VARS ==========

(define-data-var total-identities uint u0)
(define-data-var total-attestations uint u0)

;; ========== DATA MAPS ==========

;; Core identity record, only the commitment hash is stored
(define-map identities
  principal
  {
    commitment:    (buff 32),   ;; sha256 hash of off-chain identity bundle
    registered-at: uint,
    active:        bool
  }
)

;; Trusted verifier registry
(define-map verifiers principal bool)

;; Per-principal, per-claim-type attestation records
(define-map attestations
  { subject: principal, claim-type: (string-ascii 32) }
  {
    verifier:    principal,
    claim-hash:  (buff 32),   ;; hash of the specific claim value
    attested-at: uint,
    expires-at:  uint,
    revoked:     bool
  }
)

;; ========== READ-ONLY ==========

(define-read-only (get-identity (who principal))
  (map-get? identities who)
)

(define-read-only (is-verifier (who principal))
  (default-to false (map-get? verifiers who))
)

(define-read-only (get-attestation (subject principal) (claim-type (string-ascii 32)))
  (map-get? attestations { subject: subject, claim-type: claim-type })
)

(define-read-only (is-claim-valid (subject principal) (claim-type (string-ascii 32)))
  (match (map-get? attestations { subject: subject, claim-type: claim-type })
    entry
      (and
        (not (get revoked entry))
        (< stacks-block-height (get expires-at entry))
      )
    false
  )
)

(define-read-only (get-total-identities)   (var-get total-identities))
(define-read-only (get-total-attestations) (var-get total-attestations))

;; ========== PRIVATE HELPERS ==========

(define-private (identity-exists (who principal))
  (is-some (map-get? identities who))
)

(define-private (valid-expiry (expires-at uint))
  (>= expires-at (+ stacks-block-height MIN-EXPIRY-BLOCKS))
)

;; ========== PUBLIC FUNCTIONS ==========

(define-public (register-identity (commitment (buff 32)))
  (begin
    (asserts! (not (identity-exists tx-sender)) ERR-ALREADY-REGISTERED)
    (map-set identities tx-sender
      { commitment: commitment, registered-at: stacks-block-height, active: true }
    )
    (var-set total-identities (+ (var-get total-identities) u1))
    (ok true)
  )
)

(define-public (update-commitment (new-commitment (buff 32)))
  (begin
    (asserts! (identity-exists tx-sender) ERR-NOT-REGISTERED)
    (match (map-get? identities tx-sender)
      entry (map-set identities tx-sender (merge entry { commitment: new-commitment }))
      false
    )
    (ok true)
  )
)

(define-public (attest-claim
    (subject    principal)
    (claim-type (string-ascii 32))
    (claim-hash (buff 32))
    (expires-at uint))
  (begin
    (asserts! (is-verifier tx-sender)        ERR-NOT-VERIFIER)
    (asserts! (identity-exists subject)      ERR-NOT-REGISTERED)
    (asserts! (valid-expiry expires-at)      ERR-INVALID-EXPIRY)
    (asserts! (is-none (map-get? attestations { subject: subject, claim-type: claim-type }))
              ERR-CLAIM-EXISTS)
    (map-set attestations { subject: subject, claim-type: claim-type }
      { verifier: tx-sender, claim-hash: claim-hash,
        attested-at: stacks-block-height, expires-at: expires-at, revoked: false }
    )
    (var-set total-attestations (+ (var-get total-attestations) u1))
    (ok true)
  )
)

(define-public (revoke-claim (subject principal) (claim-type (string-ascii 32)))
  (begin
    (asserts! (is-verifier tx-sender) ERR-NOT-VERIFIER)
    (let ((entry (unwrap! (map-get? attestations { subject: subject, claim-type: claim-type })
                          ERR-CLAIM-NOT-FOUND)))
      (asserts! (is-eq (get verifier entry) tx-sender) ERR-NOT-VERIFIER)
      (map-set attestations { subject: subject, claim-type: claim-type }
        (merge entry { revoked: true })
      )
      (ok true)
    )
  )
)

;; ========== OWNER FUNCTIONS ==========

(define-public (add-verifier (who principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-OWNER)
    (asserts! (not (is-verifier who)) ERR-ALREADY-VERIFIER)
    (map-set verifiers who true)
    (ok true)
  )
)

(define-public (remove-verifier (who principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-OWNER)
    (map-set verifiers who false)
    (ok true)
  )
)