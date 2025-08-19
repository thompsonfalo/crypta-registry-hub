;; crypta-registry-hub
;; Advanced registry system for managing unique digital specimens with comprehensive 
;; metadata tracking, access control mechanisms, and decentralized ownership validation.
;; Implements secure storage patterns and permission-based interaction protocols.

;; -----------------------------
;; Core System Constants & Error Handling
;; -----------------------------

;; Protocol administrator established at deployment
(define-constant PROTOCOL-MASTER tx-sender)

;; Comprehensive error response codes for system operations
(define-constant ERR-SPECIMEN-NOT-FOUND (err u301))
(define-constant ERR-SPECIMEN-EXISTS (err u302)) 
(define-constant ERR-INVALID-LABEL (err u303))
(define-constant ERR-INVALID-SIZE-SPEC (err u304))
(define-constant ERR-UNAUTHORIZED-ACTION (err u305))
(define-constant ERR-INVALID-RECIPIENT (err u306))
(define-constant ERR-ADMIN-ONLY (err u307))
(define-constant ERR-ACCESS-DENIED (err u308))

;; -----------------------------
;; Primary Data Architecture
;; -----------------------------

;; Sequential specimen tracking counter
(define-data-var global-specimen-count uint u0)

;; Core specimen metadata registry with comprehensive attribute storage
(define-map specimen-vault
  { specimen-id: uint }
  {
    title: (string-ascii 64),
    curator: principal,
    size-metric: uint,
    birth-height: uint,
    description-text: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Access permission matrix for specimen visibility control
(define-map access-control-matrix
  { specimen-id: uint, accessor: principal }
  { has-access: bool }
)

;; -----------------------------
;; Internal Utility Operations
;; -----------------------------

;; Validates string length constraints within specified boundaries
(define-private (check-string-bounds (input-string (string-ascii 64)) (min-len uint) (max-len uint))
  (and 
    (>= (len input-string) min-len)
    (<= (len input-string) max-len)
  )
)

;; Advances global specimen counter and returns previous value
(define-private (advance-counter)
  (let ((current-count (var-get global-specimen-count)))
    (var-set global-specimen-count (+ current-count u1))
    (ok current-count)
  )
)

;; Verifies specimen existence in the vault registry
(define-private (specimen-exists? (specimen-id uint))
  (is-some (map-get? specimen-vault { specimen-id: specimen-id }))
)

;; Confirms curator ownership of specified specimen
(define-private (verify-curator? (specimen-id uint) (potential-curator principal))
  (match (map-get? specimen-vault { specimen-id: specimen-id })
    specimen-record (is-eq (get curator specimen-record) potential-curator)
    false
  )
)

;; Extracts size metric from specimen record
(define-private (extract-size-metric (specimen-id uint))
  (default-to u0 
    (get size-metric 
      (map-get? specimen-vault { specimen-id: specimen-id })
    )
  )
)

;; Validates individual category tag format requirements
(define-private (validate-single-tag? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Comprehensive validation of complete category tag collection
(define-private (validate-tag-collection? (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter validate-single-tag? tag-list)) (len tag-list))
  )
)

;; -----------------------------
;; External Interface Functions
;; -----------------------------

;; Creates new specimen entry with full metadata validation
(define-public (forge-new-specimen (title (string-ascii 64)) (size-metric uint) (description-text (string-ascii 128)) (category-tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get global-specimen-count) u1))
    )
    ;; Comprehensive input validation pipeline
    (asserts! (and (> (len title) u0) (< (len title) u65)) ERR-INVALID-LABEL)
    (asserts! (and (> size-metric u0) (< size-metric u1000000000)) ERR-INVALID-SIZE-SPEC)
    (asserts! (and (> (len description-text) u0) (< (len description-text) u129)) ERR-INVALID-LABEL)
    (asserts! (validate-tag-collection? category-tags) ERR-INVALID-LABEL)

    ;; Insert specimen record into vault
    (map-insert specimen-vault
      { specimen-id: next-id }
      {
        title: title,
        curator: tx-sender,
        size-metric: size-metric,
        birth-height: block-height,
        description-text: description-text,
        category-tags: category-tags
      }
    )

    ;; Grant initial access to curator
    (map-insert access-control-matrix
      { specimen-id: next-id, accessor: tx-sender }
      { has-access: true }
    )

    ;; Update global counter state
    (var-set global-specimen-count next-id)
    (ok next-id)
  )
)

;; Updates existing specimen metadata with validation checks
(define-public (update-specimen-data (specimen-id uint) (new-title (string-ascii 64)) (new-size-metric uint) (new-description (string-ascii 128)) (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (specimen-record (unwrap! (map-get? specimen-vault { specimen-id: specimen-id }) ERR-SPECIMEN-NOT-FOUND))
    )
    ;; Authorization and validation sequence
    (asserts! (specimen-exists? specimen-id) ERR-SPECIMEN-NOT-FOUND)
    (asserts! (is-eq (get curator specimen-record) tx-sender) ERR-UNAUTHORIZED-ACTION)
    (asserts! (and (> (len new-title) u0) (< (len new-title) u65)) ERR-INVALID-LABEL)
    (asserts! (and (> new-size-metric u0) (< new-size-metric u1000000000)) ERR-INVALID-SIZE-SPEC)
    (asserts! (and (> (len new-description) u0) (< (len new-description) u129)) ERR-INVALID-LABEL)
    (asserts! (validate-tag-collection? new-tags) ERR-INVALID-LABEL)

    ;; Apply updates to vault record
    (map-set specimen-vault
      { specimen-id: specimen-id }
      (merge specimen-record { 
        title: new-title, 
        size-metric: new-size-metric, 
        description-text: new-description, 
        category-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; Transfers curator rights to different principal
(define-public (transfer-curator-rights (specimen-id uint) (new-curator principal))
  (let
    (
      (specimen-record (unwrap! (map-get? specimen-vault { specimen-id: specimen-id }) ERR-SPECIMEN-NOT-FOUND))
    )
    (asserts! (specimen-exists? specimen-id) ERR-SPECIMEN-NOT-FOUND)
    (asserts! (is-eq (get curator specimen-record) tx-sender) ERR-UNAUTHORIZED-ACTION)

    ;; Execute curator transfer
    (map-set specimen-vault
      { specimen-id: specimen-id }
      (merge specimen-record { curator: new-curator })
    )
    (ok true)
  )
)

;; Removes specimen from vault permanently
(define-public (dissolve-specimen (specimen-id uint))
  (let
    (
      (specimen-record (unwrap! (map-get? specimen-vault { specimen-id: specimen-id }) ERR-SPECIMEN-NOT-FOUND))
    )
    (asserts! (specimen-exists? specimen-id) ERR-SPECIMEN-NOT-FOUND)
    (asserts! (is-eq (get curator specimen-record) tx-sender) ERR-UNAUTHORIZED-ACTION)

    ;; Execute permanent removal
    (map-delete specimen-vault { specimen-id: specimen-id })
    (ok true)
  )
)

;; Retrieves specimen description text
(define-public (fetch-specimen-description (specimen-id uint))
  (let
    (
      (specimen-record (unwrap! (map-get? specimen-vault { specimen-id: specimen-id }) ERR-SPECIMEN-NOT-FOUND))
    )
    (ok (get description-text specimen-record))
  )
)

;; Validates title format compliance
(define-public (check-title-format (title (string-ascii 64)))
  (ok (and (> (len title) u0) (<= (len title) u64)))
)

;; Counts category tags for specimen
(define-public (get-tag-count (specimen-id uint))
  (let
    (
      (specimen-record (unwrap! (map-get? specimen-vault { specimen-id: specimen-id }) ERR-SPECIMEN-NOT-FOUND))
    )
    (ok (len (get category-tags specimen-record)))
  )
)


