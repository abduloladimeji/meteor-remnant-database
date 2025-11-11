;; meteor-remnant-database
;; Establishes multi-tier authorization framework with comprehensive data integrity checks

;; ========================================
;; CONSTANT DEFINITIONS FOR ERROR HANDLING
;; ========================================

(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_ENTRY_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_FORMAT (err u403))
(define-constant ERR_METRIC_OUT_OF_RANGE (err u404))
(define-constant ERR_ACCESS_DENIED (err u405))
(define-constant ERR_ORIGIN_DATA_CORRUPT (err u406))
(define-constant ERR_ACTION_NOT_PERMITTED (err u407))
(define-constant ERR_VISIBILITY_BLOCKED (err u408))
(define-constant ERR_CREDENTIAL_MISMATCH (err u409))
(define-constant ERR_PRINCIPAL_MALFORMED (err u410))
(define-constant ERR_MONITOR_DUPLICATE (err u411))
(define-constant ERR_MONITOR_ABSENT (err u412))

(define-constant SYSTEM_AUTHORITY tx-sender)

;; ========================================
;; STATE MANAGEMENT VARIABLES
;; ========================================

(define-data-var aggregate-entry-counter uint u0)

;; ========================================
;; STRUCTURED DATA REPOSITORIES
;; ========================================

(define-map space-debris-catalog
  { debris-id: uint }
  {
    designation: (string-ascii 64),
    controller: principal,
    weight-in-grams: uint,
    registration-height: uint,
    origin-sector: (string-ascii 32),
    supplementary-info: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

(define-map observer-watchlist
  { observer: principal, monitored-debris: uint }
  {
    watch-started: uint,
    watch-refreshed: uint
  }
)

(define-map visibility-grants
  { debris-id: uint, accessor: principal }
  {
    access-enabled: bool,
    authorized-by: principal,
    authorization-height: uint
  }
)


(define-public (modify-debris-attributes (debris-id uint) (designation (string-ascii 64)) (mass uint) 
                                      (sector (string-ascii 32)) (info (string-ascii 128)) 
                                      (tags (list 10 (string-ascii 32))))
  (let
    (
      (catalog-entry (unwrap! (map-get? space-debris-catalog { debris-id: debris-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-is-registered debris-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get controller catalog-entry) tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len designation) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len designation) u65) ERR_INVALID_FORMAT)
    (asserts! (> mass u0) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (< mass u1000000000) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (> (len sector) u0) ERR_ORIGIN_DATA_CORRUPT)
    (asserts! (< (len sector) u33) ERR_ORIGIN_DATA_CORRUPT)
    (asserts! (> (len info) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len info) u129) ERR_INVALID_FORMAT)
    (asserts! (tag-collection-valid tags) ERR_INVALID_FORMAT)

    (map-set space-debris-catalog
      { debris-id: debris-id }
      (merge catalog-entry { 
        designation: designation, 
        weight-in-grams: mass, 
        origin-sector: sector, 
        supplementary-info: info, 
        category-tags: tags 
      })
    )
    (ok true)
  )
)

(define-public (purge-catalog-entry (debris-id uint))
  (let
    (
      (catalog-entry (unwrap! (map-get? space-debris-catalog { debris-id: debris-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-is-registered debris-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get controller catalog-entry) tx-sender) ERR_ACCESS_DENIED)

    (map-delete space-debris-catalog { debris-id: debris-id })
    (ok true)
  )
)

;; ========================================
;; AUTHORIZATION VERIFICATION PROTOCOLS
;; ========================================

(define-public (authenticate-operation (debris-id uint) (credential-value uint) (action-descriptor (string-ascii 32)))
  (let
    (
      (catalog-entry (unwrap! (map-get? space-debris-catalog { debris-id: debris-id }) ERR_RECORD_NOT_FOUND))
      (grant-entry (unwrap! (map-get? visibility-grants { debris-id: debris-id, accessor: tx-sender }) ERR_VISIBILITY_BLOCKED))
      (validation-hash (+ debris-id block-height (get weight-in-grams catalog-entry)))
    )
    (asserts! (entry-is-registered debris-id) ERR_RECORD_NOT_FOUND)
    (asserts! (can-access-data debris-id tx-sender) ERR_VISIBILITY_BLOCKED)
    (asserts! (> (len action-descriptor) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len action-descriptor) u33) ERR_INVALID_FORMAT)
    (asserts! (> credential-value u0) ERR_CREDENTIAL_MISMATCH)

    (asserts! (is-eq (mod validation-hash u1000) (mod credential-value u1000)) ERR_CREDENTIAL_MISMATCH)

    (map-set visibility-grants
      { debris-id: debris-id, accessor: tx-sender }
      (merge grant-entry { authorization-height: block-height })
    )

    (ok validation-hash)
  )
)

(define-public (record-audit-trail (debris-id uint) (activity-type (string-ascii 32)) (activity-details (string-ascii 96)))
  (let
    (
      (catalog-entry (unwrap! (map-get? space-debris-catalog { debris-id: debris-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-is-registered debris-id) ERR_RECORD_NOT_FOUND)
    (asserts! (can-access-data debris-id tx-sender) ERR_VISIBILITY_BLOCKED)
    (asserts! (> (len activity-type) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len activity-type) u33) ERR_INVALID_FORMAT)
    (asserts! (> (len activity-details) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len activity-details) u97) ERR_INVALID_FORMAT)

    (map-set visibility-grants
      { debris-id: debris-id, accessor: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (validate-data-consistency (debris-id uint))
  (let
    (
      (catalog-entry (unwrap! (map-get? space-debris-catalog { debris-id: debris-id }) ERR_RECORD_NOT_FOUND))
      (controller-grant (map-get? visibility-grants { debris-id: debris-id, accessor: (get controller catalog-entry) }))
    )
    (asserts! (entry-is-registered debris-id) ERR_RECORD_NOT_FOUND)
    (asserts! (requester-is-controller debris-id tx-sender) ERR_ACCESS_DENIED)

    (asserts! (is-some controller-grant) ERR_VISIBILITY_BLOCKED)
    (asserts! (and (> (len (get designation catalog-entry)) u0) (< (len (get designation catalog-entry)) u65)) ERR_INVALID_FORMAT)
    (asserts! (and (> (get weight-in-grams catalog-entry) u0) (< (get weight-in-grams catalog-entry) u1000000000)) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (and (> (len (get origin-sector catalog-entry)) u0) (< (len (get origin-sector catalog-entry)) u33)) ERR_ORIGIN_DATA_CORRUPT)
    (asserts! (and (> (len (get supplementary-info catalog-entry)) u0) (< (len (get supplementary-info catalog-entry)) u129)) ERR_INVALID_FORMAT)
    (asserts! (tag-collection-valid (get category-tags catalog-entry)) ERR_INVALID_FORMAT)

    (ok true)
  )
)

;; ========================================
;; READ-ONLY QUERY OPERATIONS
;; ========================================

(define-read-only (query-monitoring-state (debris-id uint))
  (ok (is-under-surveillance debris-id tx-sender))
)

(define-read-only (verify-visibility-rights (debris-id uint) (requester principal))
  (ok (can-access-data debris-id requester))
)

;; ========================================
;; INTERNAL VALIDATION ROUTINES
;; ========================================

(define-private (entry-is-registered (debris-id uint))
  (is-some (map-get? space-debris-catalog { debris-id: debris-id }))
)

(define-private (requester-is-controller (debris-id uint) (requester principal))
  (match (map-get? space-debris-catalog { debris-id: debris-id })
    catalog-entry (is-eq (get controller catalog-entry) requester)
    false
  )
)

(define-private (principal-is-legitimate (target principal))
  (not (is-eq target 'ST000000000000000000002AMW42H))
)

(define-private (can-access-data (debris-id uint) (requester principal))
  (match (map-get? visibility-grants { debris-id: debris-id, accessor: requester })
    grant-entry (get access-enabled grant-entry)
    false
  )
)

(define-private (is-under-surveillance (debris-id uint) (requester principal))
  (is-some (map-get? observer-watchlist { observer: requester, monitored-debris: debris-id }))
)

(define-private (extract-mass-value (debris-id uint))
  (default-to u0 
    (get weight-in-grams 
      (map-get? space-debris-catalog { debris-id: debris-id })
    )
  )
)

;; ========================================
;; TAG VALIDATION SUBSYSTEM
;; ========================================

(define-private (tag-is-acceptable (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (tag-collection-valid (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter tag-is-acceptable tags)) (len tags))
  )
)

;; ========================================
;; CORE REGISTRATION INTERFACE
;; ========================================

(define-public (catalog-new-debris (designation (string-ascii 64)) (mass uint) (sector (string-ascii 32)) 
                                   (info (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get aggregate-entry-counter) u1))
    )
    (asserts! (> (len designation) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len designation) u65) ERR_INVALID_FORMAT)
    (asserts! (> mass u0) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (< mass u1000000000) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (> (len sector) u0) ERR_ORIGIN_DATA_CORRUPT)
    (asserts! (< (len sector) u33) ERR_ORIGIN_DATA_CORRUPT)
    (asserts! (> (len info) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len info) u129) ERR_INVALID_FORMAT)
    (asserts! (tag-collection-valid tags) ERR_INVALID_FORMAT)

    (map-insert space-debris-catalog
      { debris-id: next-id }
      {
        designation: designation,
        controller: tx-sender,
        weight-in-grams: mass,
        registration-height: block-height,
        origin-sector: sector,
        supplementary-info: info,
        category-tags: tags
      }
    )

    (map-insert visibility-grants
      { debris-id: next-id, accessor: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (var-set aggregate-entry-counter next-id)
    (ok next-id)
  )
)

;; ========================================
;; SURVEILLANCE MANAGEMENT FUNCTIONS
;; ========================================

(define-public (register-for-monitoring (debris-id uint))
  (let
    (
      (catalog-entry (unwrap! (map-get? space-debris-catalog { debris-id: debris-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-is-registered debris-id) ERR_RECORD_NOT_FOUND)
    (asserts! (can-access-data debris-id tx-sender) ERR_VISIBILITY_BLOCKED)
    (asserts! (not (is-under-surveillance debris-id tx-sender)) ERR_MONITOR_DUPLICATE)

    (map-insert observer-watchlist
      { observer: tx-sender, monitored-debris: debris-id }
      {
        watch-started: block-height,
        watch-refreshed: block-height
      }
    )
    (ok true)
  )
)

(define-public (deregister-from-monitoring (debris-id uint))
  (let
    (
      (catalog-entry (unwrap! (map-get? space-debris-catalog { debris-id: debris-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-is-registered debris-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-under-surveillance debris-id tx-sender) ERR_MONITOR_ABSENT)

    (map-delete observer-watchlist { observer: tx-sender, monitored-debris: debris-id })
    (ok true)
  )
)

;; ========================================
;; VISIBILITY CONTROL OPERATIONS
;; ========================================

(define-public (authorize-viewer (debris-id uint) (target principal))
  (let
    (
      (catalog-entry (unwrap! (map-get? space-debris-catalog { debris-id: debris-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-is-registered debris-id) ERR_RECORD_NOT_FOUND)
    (asserts! (requester-is-controller debris-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq target tx-sender)) ERR_CREDENTIAL_MISMATCH)

    (map-set visibility-grants
      { debris-id: debris-id, accessor: target }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-viewer-authorization (debris-id uint) (target principal))
  (let
    (
      (catalog-entry (unwrap! (map-get? space-debris-catalog { debris-id: debris-id }) ERR_RECORD_NOT_FOUND))
      (grant-entry (unwrap! (map-get? visibility-grants { debris-id: debris-id, accessor: target }) ERR_ACCESS_DENIED))
    )
    (asserts! (entry-is-registered debris-id) ERR_RECORD_NOT_FOUND)
    (asserts! (requester-is-controller debris-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq target tx-sender)) ERR_CREDENTIAL_MISMATCH)

    (map-delete visibility-grants { debris-id: debris-id, accessor: target })

    (if (is-under-surveillance debris-id target)
      (map-delete observer-watchlist { observer: target, monitored-debris: debris-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; OWNERSHIP TRANSITION HANDLERS
;; ========================================

(define-public (reassign-controller (debris-id uint) (successor principal))
  (let
    (
      (catalog-entry (unwrap! (map-get? space-debris-catalog { debris-id: debris-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-is-registered debris-id) ERR_RECORD_NOT_FOUND)
    (asserts! (requester-is-controller debris-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq successor tx-sender)) ERR_CREDENTIAL_MISMATCH)
    (asserts! (principal-is-legitimate successor) ERR_PRINCIPAL_MALFORMED)

    (map-set space-debris-catalog
      { debris-id: debris-id }
      (merge catalog-entry { controller: successor })
    )

    (map-set visibility-grants
      { debris-id: debris-id, accessor: successor }
      {
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; PRIVILEGED ADMINISTRATIVE FUNCTIONS
;; ========================================

(define-public (execute-emergency-override (debris-id uint) (override-controller principal) (justification (string-ascii 64)))
  (let
    (
      (catalog-entry (unwrap! (map-get? space-debris-catalog { debris-id: debris-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_AUTHORITY) ERR_ACCESS_DENIED)
    (asserts! (entry-is-registered debris-id) ERR_RECORD_NOT_FOUND)
    (asserts! (principal-is-legitimate override-controller) ERR_PRINCIPAL_MALFORMED)
    (asserts! (> (len justification) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len justification) u65) ERR_INVALID_FORMAT)
    (asserts! (not (is-eq override-controller (get controller catalog-entry))) ERR_CREDENTIAL_MISMATCH)

    (map-set space-debris-catalog
      { debris-id: debris-id }
      (merge catalog-entry { controller: override-controller })
    )

    (map-set visibility-grants
      { debris-id: debris-id, accessor: override-controller }
      {
        access-enabled: true,
        authorized-by: SYSTEM_AUTHORITY,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (eliminate-all-grants (debris-id uint))
  (let
    (
      (catalog-entry (unwrap! (map-get? space-debris-catalog { debris-id: debris-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-is-registered debris-id) ERR_RECORD_NOT_FOUND)
    (asserts! (requester-is-controller debris-id tx-sender) ERR_ACCESS_DENIED)

    (map-set visibility-grants
      { debris-id: debris-id, accessor: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

