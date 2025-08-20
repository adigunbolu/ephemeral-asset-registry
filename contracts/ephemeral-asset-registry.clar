;; Ephemeral Asset Registry Protocol
;; A comprehensive protocol for managing ephemeral digital assets with full verification
;; capabilities, access control mechanisms, and secure ownership management.
;; Provides complete lifecycle management for digital assets including creation,
;; modification, transfer, and removal operations with proper validation.

;; Protocol response codes
(define-constant RESP-INVALID-IDENTIFIER (err u303))
(define-constant RESP-INVALID-MAGNITUDE (err u304))
(define-constant RESP-UNAUTHORIZED-ACCESS (err u305))
(define-constant RESP-INVALID-RECIPIENT (err u306))
(define-constant RESP-ADMIN-ONLY-OPERATION (err u307))
(define-constant RESP-FORBIDDEN-ACTION (err u308))
(define-constant RESP-ASSET-NOT-EXISTS (err u301))
(define-constant RESP-DUPLICATE-ASSET (err u302))

;; Protocol administrator established at deployment
(define-constant PROTOCOL-AUTHORITY tx-sender)

;; Asset registry storage mechanism
(define-map ephemeral-registry
  { asset-id: uint }
  {
    identifier: (string-ascii 64),
    creator: principal,
    magnitude: uint,
    created-at: uint,
    description: (string-ascii 128),
    classification: (list 10 (string-ascii 32))
  }
)

;; Access control matrix for asset visibility
(define-map access-control-matrix
  { asset-id: uint, accessor: principal }
  { authorized: bool }
)

;; Registry counter for unique asset identification
(define-data-var registry-counter uint u0)

;; Validate if accessor is the asset creator
(define-private (is-asset-creator? (asset-id uint) (accessor principal))
  (match (map-get? ephemeral-registry { asset-id: asset-id })
    registry-record (is-eq (get creator registry-record) accessor)
    false
  )
)

;; Retrieve magnitude value for specified asset
(define-private (get-asset-magnitude (asset-id uint))
  (default-to u0 
    (get magnitude 
      (map-get? ephemeral-registry { asset-id: asset-id })
    )
  )
)

;; Verify single classification entry validity
(define-private (is-valid-classification? (classification-entry (string-ascii 32)))
  (and 
    (> (len classification-entry) u0)
    (< (len classification-entry) u33)
  )
)

;; Validate complete classification list structure
(define-private (validate-classification-list? (classification-list (list 10 (string-ascii 32))))
  (and
    (> (len classification-list) u0)
    (<= (len classification-list) u10)
    (is-eq (len (filter is-valid-classification? classification-list)) (len classification-list))
  )
)

;; Verify string field meets length requirements
(define-private (check-string-bounds (input-string (string-ascii 64)) (min-length uint) (max-length uint))
  (and 
    (>= (len input-string) min-length)
    (<= (len input-string) max-length)
  )
)

;; Safely increment the registry counter
(define-private (advance-registry-counter)
  (let ((current-count (var-get registry-counter)))
    (var-set registry-counter (+ current-count u1))
    (ok current-count)
  )
)

;; Check if asset exists in registry
(define-private (asset-exists? (asset-id uint))
  (is-some (map-get? ephemeral-registry { asset-id: asset-id }))
)

;; Public function to validate identifier format compliance
(define-public (validate-identifier-format (identifier (string-ascii 64)))
  (ok (and (> (len identifier) u0) (<= (len identifier) u64)))
)

;; Transfer asset ownership to different principal
(define-public (reassign-asset-ownership (asset-id uint) (new-creator principal))
  (let
    (
      (registry-record (unwrap! (map-get? ephemeral-registry { asset-id: asset-id }) RESP-ASSET-NOT-EXISTS))
    )
    (asserts! (asset-exists? asset-id) RESP-ASSET-NOT-EXISTS)
    (asserts! (is-eq (get creator registry-record) tx-sender) RESP-UNAUTHORIZED-ACCESS)

    ;; Update registry with new creator
    (map-set ephemeral-registry
      { asset-id: asset-id }
      (merge registry-record { creator: new-creator })
    )
    (ok true)
  )
)

;; Create new ephemeral asset in registry
(define-public (create-ephemeral-asset (identifier (string-ascii 64)) (magnitude uint) (description (string-ascii 128)) (classification (list 10 (string-ascii 32))))
  (let
    (
      (next-asset-id (+ (var-get registry-counter) u1))
    )
    ;; Comprehensive input validation
    (asserts! (and (> (len identifier) u0) (< (len identifier) u65)) RESP-INVALID-IDENTIFIER)
    (asserts! (and (> magnitude u0) (< magnitude u1000000000)) RESP-INVALID-MAGNITUDE)
    (asserts! (and (> (len description) u0) (< (len description) u129)) RESP-INVALID-IDENTIFIER)
    (asserts! (validate-classification-list? classification) RESP-INVALID-IDENTIFIER)

    ;; Insert new registry entry
    (map-insert ephemeral-registry
      { asset-id: next-asset-id }
      {
        identifier: identifier,
        creator: tx-sender,
        magnitude: magnitude,
        created-at: block-height,
        description: description,
        classification: classification
      }
    )

    ;; Grant initial access to creator
    (map-insert access-control-matrix
      { asset-id: next-asset-id, accessor: tx-sender }
      { authorized: true }
    )

    ;; Update counter and return asset identifier
    (var-set registry-counter next-asset-id)
    (ok next-asset-id)
  )
)

;; Retrieve asset description information
(define-public (get-asset-description (asset-id uint))
  (let
    (
      (registry-record (unwrap! (map-get? ephemeral-registry { asset-id: asset-id }) RESP-ASSET-NOT-EXISTS))
    )
    (ok (get description registry-record))
  )
)

;; Verify accessor has viewing authorization
(define-public (check-access-authorization (asset-id uint) (accessor principal))
  (let
    (
      (access-record (map-get? access-control-matrix { asset-id: asset-id, accessor: accessor }))
    )
    (ok (is-some access-record))
  )
)

;; Calculate classification count for asset
(define-public (get-classification-count (asset-id uint))
  (let
    (
      (registry-record (unwrap! (map-get? ephemeral-registry { asset-id: asset-id }) RESP-ASSET-NOT-EXISTS))
    )
    (ok (len (get classification registry-record)))
  )
)

;; Update existing asset properties
(define-public (update-asset-properties (asset-id uint) (new-identifier (string-ascii 64)) (new-magnitude uint) (new-description (string-ascii 128)) (new-classification (list 10 (string-ascii 32))))
  (let
    (
      (registry-record (unwrap! (map-get? ephemeral-registry { asset-id: asset-id }) RESP-ASSET-NOT-EXISTS))
    )
    ;; Authorization and validation checks
    (asserts! (asset-exists? asset-id) RESP-ASSET-NOT-EXISTS)
    (asserts! (is-eq (get creator registry-record) tx-sender) RESP-UNAUTHORIZED-ACCESS)
    (asserts! (and (> (len new-identifier) u0) (< (len new-identifier) u65)) RESP-INVALID-IDENTIFIER)
    (asserts! (and (> new-magnitude u0) (< new-magnitude u1000000000)) RESP-INVALID-MAGNITUDE)
    (asserts! (and (> (len new-description) u0) (< (len new-description) u129)) RESP-INVALID-IDENTIFIER)
    (asserts! (validate-classification-list? new-classification) RESP-INVALID-IDENTIFIER)

    ;; Apply updates to registry
    (map-set ephemeral-registry
      { asset-id: asset-id }
      (merge registry-record { 
        identifier: new-identifier, 
        magnitude: new-magnitude, 
        description: new-description, 
        classification: new-classification 
      })
    )
    (ok true)
  )
)

;; Permanently delete asset from registry
(define-public (delete-ephemeral-asset (asset-id uint))
  (let
    (
      (registry-record (unwrap! (map-get? ephemeral-registry { asset-id: asset-id }) RESP-ASSET-NOT-EXISTS))
    )
    (asserts! (asset-exists? asset-id) RESP-ASSET-NOT-EXISTS)
    (asserts! (is-eq (get creator registry-record) tx-sender) RESP-UNAUTHORIZED-ACCESS)

    ;; Remove from registry
    (map-delete ephemeral-registry { asset-id: asset-id })
    (ok true)
  )
)

