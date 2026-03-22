;; Redact - Trade Secret Protection Layer
;; Access-controlled confidential business information with audit trails and breach detection

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED         (err u1000))
(define-constant ERR-SECRET-NOT-FOUND       (err u1001))
(define-constant ERR-ALREADY-EXISTS         (err u1002))
(define-constant ERR-INVALID-CLASSIFICATION (err u1003))
(define-constant ERR-ACCESS-DENIED          (err u1004))
(define-constant ERR-SECRET-REVOKED         (err u1005))
(define-constant ERR-GRANT-NOT-FOUND        (err u1006))
(define-constant ERR-GRANT-EXPIRED          (err u1007))
(define-constant ERR-SELF-GRANT             (err u1008))
(define-constant ERR-BREACH-LOCKED          (err u1009))
(define-constant ERR-INVALID-TTL            (err u1010))
(define-constant ERR-MAX-GRANTS-REACHED     (err u1011))
(define-constant ERR-INVALID-LABEL          (err u1012))
(define-constant ERR-NOT-OWNER              (err u1013))
(define-constant ERR-NOT-FOUND              (err u1014))

;; Classification levels: 1=CONFIDENTIAL, 2=SECRET, 3=TOP-SECRET
(define-constant CLASSIFICATION-CONFIDENTIAL u1)
(define-constant CLASSIFICATION-SECRET       u2)
(define-constant CLASSIFICATION-TOP-SECRET   u3)

;; Breach threshold: number of unauthorized access attempts before lockdown
(define-constant BREACH-THRESHOLD u5)

;; Maximum access grants per secret
(define-constant MAX-GRANTS u50)

;; Maximum TTL for a grant in blocks (~1 year at ~10 min/block)
(define-constant MAX-GRANT-TTL u52560)

;; ============================================================
;; DATA MAPS AND VARS
;; ============================================================

;; Global secret counter
(define-data-var secret-nonce uint u0)

;; Global audit log counter
(define-data-var audit-nonce uint u0)

;; Global breach report counter
(define-data-var breach-report-nonce uint u0)

;; Registry of admins (addresses that can manage any secret)
(define-map admins
  { admin: principal }
  { added-at: uint, added-by: principal }
)

;; Core secret record
(define-map secrets
  { secret-id: uint }
  {
    owner:          principal,
    label:          (string-ascii 64),
    classification: uint,
    content-hash:   (buff 32),   ;; SHA-256 hash of the actual secret payload (stored off-chain)
    created-at:     uint,
    updated-at:     uint,
    is-revoked:     bool,
    breach-count:   uint,
    breach-locked:  bool,
    grant-count:    uint
  }
)

;; Per-owner secret count tracker
(define-map owner-secret-count
  { owner: principal }
  { count: uint }
)

;; Per-grantee access grants for a secret
(define-map access-grants
  { secret-id: uint, grantee: principal }
  {
    granted-by:     principal,
    granted-at:     uint,
    expires-at:     uint,           ;; block height; u0 = never expires
    can-redelegate: bool,
    is-active:      bool
  }
)

;; Audit log entries (immutable append-only trail)
(define-map audit-log
  { entry-id: uint }
  {
    secret-id:    uint,
    actor:        principal,
    action:       (string-ascii 32),
    target:       (optional principal),
    block-height: uint,
    success:      bool,
    note:         (string-ascii 128)
  }
)

;; Breach report records
(define-map breach-reports
  { report-id: uint }
  {
    secret-id:    uint,
    reported-by:  principal,
    suspect:      (optional principal),
    block-height: uint,
    description:  (string-ascii 256)
  }
)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-admin (addr principal))
  (or
    (is-eq addr CONTRACT-OWNER)
    (is-some (map-get? admins { admin: addr }))
  )
)

(define-private (write-audit
  (secret-id uint)
  (actor principal)
  (action (string-ascii 32))
  (target (optional principal))
  (success bool)
  (note (string-ascii 128))
)
  (let ((entry-id (+ (var-get audit-nonce) u1)))
    (var-set audit-nonce entry-id)
    (map-set audit-log
      { entry-id: entry-id }
      {
        secret-id:    secret-id,
        actor:        actor,
        action:       action,
        target:       target,
        block-height: stacks-block-height,
        success:      success,
        note:         note
      }
    )
    entry-id
  )
)

(define-private (valid-classification (level uint))
  (or
    (is-eq level CLASSIFICATION-CONFIDENTIAL)
    (is-eq level CLASSIFICATION-SECRET)
    (is-eq level CLASSIFICATION-TOP-SECRET)
  )
)

(define-private (grant-active (secret-id uint) (grantee principal))
  (match (map-get? access-grants { secret-id: secret-id, grantee: grantee })
    grant
      (and
        (get is-active grant)
        (or
          (is-eq (get expires-at grant) u0)
          (>= (get expires-at grant) stacks-block-height)
        )
      )
    false
  )
)

(define-private (can-access (secret-id uint) (accessor principal))
  (match (map-get? secrets { secret-id: secret-id })
    secret
      (and
        (not (get is-revoked secret))
        (not (get breach-locked secret))
        (or
          (is-eq accessor (get owner secret))
          (is-admin accessor)
          (grant-active secret-id accessor)
        )
      )
    false
  )
)

(define-private (increment-breach (secret-id uint) (suspect (optional principal)))
  (match (map-get? secrets { secret-id: secret-id })
    secret
      (let (
        (new-count (+ (get breach-count secret) u1))
        (should-lock (>= new-count BREACH-THRESHOLD))
      )
        (map-set secrets { secret-id: secret-id }
          (merge secret {
            breach-count:  new-count,
            breach-locked: (or (get breach-locked secret) should-lock)
          })
        )
        (write-audit
          secret-id
          tx-sender
          "BREACH-ATTEMPT"
          suspect
          false
          (if should-lock
            "breach threshold reached - secret locked"
            "unauthorized access attempt recorded"
          )
        )
        true
      )
    false
  )
)

;; ============================================================
;; ADMIN MANAGEMENT
;; ============================================================

;; Add a new admin (owner or existing admin only)
(define-public (add-admin (new-admin principal))
  (begin
    (asserts! (is-admin tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? admins { admin: new-admin })) ERR-ALREADY-EXISTS)
    (map-set admins
      { admin: new-admin }
      { added-at: stacks-block-height, added-by: tx-sender }
    )
    (write-audit u0 tx-sender "ADD-ADMIN" (some new-admin) true "admin added")
    (ok true)
  )
)

;; Remove an admin (contract owner only)
(define-public (remove-admin (target-admin principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (is-some (map-get? admins { admin: target-admin })) ERR-NOT-FOUND)
    (map-delete admins { admin: target-admin })
    (write-audit u0 tx-sender "REMOVE-ADMIN" (some target-admin) true "admin removed")
    (ok true)
  )
)

;; ============================================================
;; SECRET MANAGEMENT
;; ============================================================

;; Register a new trade secret
(define-public (register-secret
  (label          (string-ascii 64))
  (classification uint)
  (content-hash   (buff 32))
)
  (begin
    (asserts! (valid-classification classification) ERR-INVALID-CLASSIFICATION)
    (asserts! (> (len label) u0) ERR-INVALID-LABEL)
    (let ((secret-id (+ (var-get secret-nonce) u1)))
      (var-set secret-nonce secret-id)
      (map-set secrets { secret-id: secret-id }
        {
          owner:          tx-sender,
          label:          label,
          classification: classification,
          content-hash:   content-hash,
          created-at:     stacks-block-height,
          updated-at:     stacks-block-height,
          is-revoked:     false,
          breach-count:   u0,
          breach-locked:  false,
          grant-count:    u0
        }
      )
      (match (map-get? owner-secret-count { owner: tx-sender })
        existing
          (map-set owner-secret-count { owner: tx-sender }
            { count: (+ (get count existing) u1) }
          )
        (map-set owner-secret-count { owner: tx-sender } { count: u1 })
      )
      (write-audit secret-id tx-sender "REGISTER" none true "secret registered")
      (ok secret-id)
    )
  )
)

;; Update the content hash of an existing secret (new version of the payload)
(define-public (update-secret-hash
  (secret-id    uint)
  (content-hash (buff 32))
)
  (match (map-get? secrets { secret-id: secret-id })
    secret
      (begin
        (asserts!
          (or (is-eq tx-sender (get owner secret)) (is-admin tx-sender))
          ERR-NOT-AUTHORIZED
        )
        (asserts! (not (get is-revoked secret)) ERR-SECRET-REVOKED)
        (asserts! (not (get breach-locked secret)) ERR-BREACH-LOCKED)
        (map-set secrets { secret-id: secret-id }
          (merge secret {
            content-hash: content-hash,
            updated-at:   stacks-block-height
          })
        )
        (write-audit secret-id tx-sender "UPDATE-HASH" none true "content hash updated")
        (ok true)
      )
    ERR-SECRET-NOT-FOUND
  )
)

;; Reclassify a secret (owner or admin only)
(define-public (reclassify-secret
  (secret-id      uint)
  (classification uint)
)
  (begin
    (asserts! (valid-classification classification) ERR-INVALID-CLASSIFICATION)
    (match (map-get? secrets { secret-id: secret-id })
      secret
        (begin
          (asserts!
            (or (is-eq tx-sender (get owner secret)) (is-admin tx-sender))
            ERR-NOT-AUTHORIZED
          )
          (asserts! (not (get is-revoked secret)) ERR-SECRET-REVOKED)
          (map-set secrets { secret-id: secret-id }
            (merge secret {
              classification: classification,
              updated-at:     stacks-block-height
            })
          )
          (write-audit secret-id tx-sender "RECLASSIFY" none true "classification updated")
          (ok true)
        )
      ERR-SECRET-NOT-FOUND
    )
  )
)

;; Permanently revoke a secret (cannot be un-revoked)
(define-public (revoke-secret (secret-id uint))
  (match (map-get? secrets { secret-id: secret-id })
    secret
      (begin
        (asserts!
          (or (is-eq tx-sender (get owner secret)) (is-admin tx-sender))
          ERR-NOT-AUTHORIZED
        )
        (asserts! (not (get is-revoked secret)) ERR-SECRET-REVOKED)
        (map-set secrets { secret-id: secret-id }
          (merge secret {
            is-revoked: true,
            updated-at: stacks-block-height
          })
        )
        (write-audit secret-id tx-sender "REVOKE" none true "secret permanently revoked")
        (ok true)
      )
    ERR-SECRET-NOT-FOUND
  )
)

;; Transfer ownership of a secret to a new principal
(define-public (transfer-ownership
  (secret-id uint)
  (new-owner principal)
)
  (match (map-get? secrets { secret-id: secret-id })
    secret
      (begin
        (asserts! (is-eq tx-sender (get owner secret)) ERR-NOT-OWNER)
        (asserts! (not (get is-revoked secret)) ERR-SECRET-REVOKED)
        (asserts! (not (is-eq tx-sender new-owner)) ERR-SELF-GRANT)
        (map-set secrets { secret-id: secret-id }
          (merge secret {
            owner:      new-owner,
            updated-at: stacks-block-height
          })
        )
        (write-audit
          secret-id tx-sender "TRANSFER-OWNERSHIP" (some new-owner) true "ownership transferred"
        )
        (ok true)
      )
    ERR-SECRET-NOT-FOUND
  )
)

;; ============================================================
;; ACCESS GRANT MANAGEMENT
;; ============================================================

;; Grant access to a grantee for a specific secret
(define-public (grant-access
  (secret-id      uint)
  (grantee        principal)
  (expires-at     uint)        ;; block height; pass u0 for no expiry
  (can-redelegate bool)
)
  (match (map-get? secrets { secret-id: secret-id })
    secret
      (begin
        (asserts! (not (get is-revoked secret)) ERR-SECRET-REVOKED)
        (asserts! (not (get breach-locked secret)) ERR-BREACH-LOCKED)
        (asserts! (not (is-eq grantee tx-sender)) ERR-SELF-GRANT)
        ;; Only owner, admin, or active delegator with re-delegation right can grant
        (asserts!
          (or
            (is-eq tx-sender (get owner secret))
            (is-admin tx-sender)
            (and
              (grant-active secret-id tx-sender)
              (get can-redelegate
                (unwrap!
                  (map-get? access-grants { secret-id: secret-id, grantee: tx-sender })
                  ERR-ACCESS-DENIED
                )
              )
            )
          )
          ERR-NOT-AUTHORIZED
        )
        ;; Validate expiry: must be in the future and within MAX-GRANT-TTL
        (asserts!
          (or
            (is-eq expires-at u0)
            (and
              (> expires-at stacks-block-height)
              (<= (- expires-at stacks-block-height) MAX-GRANT-TTL)
            )
          )
          ERR-INVALID-TTL
        )
        ;; Enforce max grants cap
        (asserts! (< (get grant-count secret) MAX-GRANTS) ERR-MAX-GRANTS-REACHED)
        (map-set access-grants
          { secret-id: secret-id, grantee: grantee }
          {
            granted-by:     tx-sender,
            granted-at:     stacks-block-height,
            expires-at:     expires-at,
            can-redelegate: can-redelegate,
            is-active:      true
          }
        )
        (map-set secrets { secret-id: secret-id }
          (merge secret { grant-count: (+ (get grant-count secret) u1) })
        )
        (write-audit secret-id tx-sender "GRANT-ACCESS" (some grantee) true "access granted")
        (ok true)
      )
    ERR-SECRET-NOT-FOUND
  )
)

;; Revoke a specific grantee's access (owner or admin only)
(define-public (revoke-access
  (secret-id uint)
  (grantee   principal)
)
  (match (map-get? secrets { secret-id: secret-id })
    secret
      (begin
        (asserts!
          (or (is-eq tx-sender (get owner secret)) (is-admin tx-sender))
          ERR-NOT-AUTHORIZED
        )
        (asserts!
          (is-some (map-get? access-grants { secret-id: secret-id, grantee: grantee }))
          ERR-GRANT-NOT-FOUND
        )
        (map-set access-grants
          { secret-id: secret-id, grantee: grantee }
          (merge
            (unwrap-panic
              (map-get? access-grants { secret-id: secret-id, grantee: grantee })
            )
            { is-active: false }
          )
        )
        (write-audit secret-id tx-sender "REVOKE-ACCESS" (some grantee) true "access revoked")
        (ok true)
      )
    ERR-SECRET-NOT-FOUND
  )
)

;; Grantee voluntarily surrenders their own access
(define-public (surrender-access (secret-id uint))
  (begin
    (asserts!
      (is-some (map-get? access-grants { secret-id: secret-id, grantee: tx-sender }))
      ERR-GRANT-NOT-FOUND
    )
    (map-set access-grants
      { secret-id: secret-id, grantee: tx-sender }
      (merge
        (unwrap-panic
          (map-get? access-grants { secret-id: secret-id, grantee: tx-sender })
        )
        { is-active: false }
      )
    )
    (write-audit secret-id tx-sender "SURRENDER-ACCESS" none true "grantee surrendered access")
    (ok true)
  )
)

;; ============================================================
;; ACCESS VERIFICATION
;; ============================================================

;; Attempt to read a secret - records the access attempt in the audit log
(define-public (access-secret (secret-id uint))
  (match (map-get? secrets { secret-id: secret-id })
    secret
      (if (can-access secret-id tx-sender)
        (begin
          (write-audit secret-id tx-sender "ACCESS" none true "authorized access")
          (ok {
            label:          (get label secret),
            classification: (get classification secret),
            content-hash:   (get content-hash secret),
            owner:          (get owner secret),
            updated-at:     (get updated-at secret)
          })
        )
        (begin
          (increment-breach secret-id (some tx-sender))
          ERR-ACCESS-DENIED
        )
      )
    ERR-SECRET-NOT-FOUND
  )
)

;; ============================================================
;; BREACH MANAGEMENT
;; ============================================================

;; File an explicit breach report for a secret
(define-public (report-breach
  (secret-id   uint)
  (suspect     (optional principal))
  (description (string-ascii 256))
)
  (match (map-get? secrets { secret-id: secret-id })
    secret
      (begin
        ;; Only owner, admin, or an active grantee may file a report
        (asserts!
          (or
            (is-eq tx-sender (get owner secret))
            (is-admin tx-sender)
            (grant-active secret-id tx-sender)
          )
          ERR-NOT-AUTHORIZED
        )
        (let ((report-id (+ (var-get breach-report-nonce) u1)))
          (var-set breach-report-nonce report-id)
          (map-set breach-reports
            { report-id: report-id }
            {
              secret-id:    secret-id,
              reported-by:  tx-sender,
              suspect:      suspect,
              block-height: stacks-block-height,
              description:  description
            }
          )
          (increment-breach secret-id suspect)
          (write-audit
            secret-id tx-sender "BREACH-REPORT" suspect true "breach report filed"
          )
          (ok report-id)
        )
      )
    ERR-SECRET-NOT-FOUND
  )
)

;; Unlock a breach-locked secret after review (owner or admin only)
(define-public (unlock-secret (secret-id uint))
  (match (map-get? secrets { secret-id: secret-id })
    secret
      (begin
        (asserts!
          (or (is-eq tx-sender (get owner secret)) (is-admin tx-sender))
          ERR-NOT-AUTHORIZED
        )
        (asserts! (get breach-locked secret) ERR-NOT-AUTHORIZED)
        (map-set secrets { secret-id: secret-id }
          (merge secret {
            breach-locked: false,
            breach-count:  u0,
            updated-at:    stacks-block-height
          })
        )
        (write-audit
          secret-id tx-sender "UNLOCK" none true "secret unlocked after breach review"
        )
        (ok true)
      )
    ERR-SECRET-NOT-FOUND
  )
)

;; ============================================================
;; READ-ONLY VIEWS
;; ============================================================

(define-read-only (get-secret-meta (secret-id uint))
  (map-get? secrets { secret-id: secret-id })
)

(define-read-only (get-grant (secret-id uint) (grantee principal))
  (map-get? access-grants { secret-id: secret-id, grantee: grantee })
)

(define-read-only (check-access (secret-id uint) (accessor principal))
  (can-access secret-id accessor)
)

(define-read-only (get-audit-entry (entry-id uint))
  (map-get? audit-log { entry-id: entry-id })
)

(define-read-only (get-breach-report (report-id uint))
  (map-get? breach-reports { report-id: report-id })
)

(define-read-only (get-audit-count)
  (var-get audit-nonce)
)

(define-read-only (get-secret-count)
  (var-get secret-nonce)
)

(define-read-only (get-breach-report-count)
  (var-get breach-report-nonce)
)

(define-read-only (get-owner-secret-count (owner principal))
  (default-to { count: u0 } (map-get? owner-secret-count { owner: owner }))
)

(define-read-only (is-contract-admin (addr principal))
  (is-admin addr)
)

(define-read-only (grant-is-active (secret-id uint) (grantee principal))
  (grant-active secret-id grantee)
)
