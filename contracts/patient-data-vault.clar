
;; title: patient-data-vault
;; version: 1.0.0
;; summary: Manages patient medical records and access control
;; description: Securely stores encrypted patient records with granular access controls

;; Error codes
(define-constant ERR-UNAUTHORIZED u1)
(define-constant ERR-NOT-FOUND u2)
(define-constant ERR-ALREADY-EXISTS u3)
(define-constant ERR-EXPIRED u4)
(define-constant ERR-INVALID-ACCESS-LEVEL u5)
(define-constant ERR-UNAUTHORIZED-EMERGENCY u6)
(define-constant ERR-INVALID-INPUT u7)

;; Access level constants
(define-constant ACCESS-LEVEL-NONE u0)
(define-constant ACCESS-LEVEL-BASIC u1) ;; Basic info like allergies, blood type
(define-constant ACCESS-LEVEL-STANDARD u2) ;; Standard medical history
(define-constant ACCESS-LEVEL-FULL u3) ;; Full medical record access
(define-constant ACCESS-LEVEL-EMERGENCY u4) ;; Emergency access (limited time)

;; Record type constants
(define-constant RECORD-TYPE-BASIC u1) ;; Basic patient info
(define-constant RECORD-TYPE-DIAGNOSIS u2) ;; Diagnoses
(define-constant RECORD-TYPE-MEDICATION u3) ;; Medication history
(define-constant RECORD-TYPE-LABWORK u4) ;; Lab results
(define-constant RECORD-TYPE-IMAGING u5) ;; Imaging data references
(define-constant RECORD-TYPE-NOTES u6) ;; Clinical notes

;; Data structures
(define-map patients 
  { patient-id: principal }
  {
    active: bool,
    registered-at: uint,
    emergency-contact: (optional principal),
    default-access-level: uint,
    encrypted-metadata: (string-utf8 1024)
  }
)

(define-map medical-records
  { patient-id: principal, record-id: (string-utf8 36), record-type: uint }
  {
    created-at: uint,
    updated-at: uint,
    provider-id: principal,
    encrypted-data: (string-utf8 4096),
    metadata: (string-utf8 256),
    is-active: bool
  }
)

(define-map access-grants
  { patient-id: principal, provider-id: principal }
  {
    access-level: uint,
    granted-at: uint,
    expires-at: uint,
    emergency-override: bool,
    record-type-restrictions: (list 20 uint)
  }
)

(define-map access-logs
  { log-id: (string-ascii 36) }
  {
    patient-id: principal,
    provider-id: principal,
    record-id: (optional (string-utf8 36)),
    access-type: (string-ascii 20), ;; "view", "add", "update", "grant", "revoke", etc.
    timestamp: uint,
    access-level: uint,
    emergency-access: bool
  }
)

;; Public functions

;; Registers a new patient in the system
(define-public (register-patient (encrypted-metadata (string-utf8 1024)))
  (let
    (
      (caller tx-sender)
    )
    (asserts! (is-none (map-get? patients { patient-id: caller })) (err ERR-ALREADY-EXISTS))
    (map-set patients
      { patient-id: caller }
      {
        active: true,
        registered-at: (var-get current-block-height),
        emergency-contact: none,
        default-access-level: ACCESS-LEVEL-NONE,
        encrypted-metadata: encrypted-metadata
      }
    )
    (ok true)
  )
)

;; Updates patient information
(define-public (update-patient-info 
                (emergency-contact (optional principal))
                (default-access-level uint)
                (encrypted-metadata (string-utf8 1024)))
  (let
    (
      (caller tx-sender)
      (patient-data (unwrap! (map-get? patients { patient-id: caller }) (err ERR-NOT-FOUND)))
    )
    (asserts! (<= default-access-level ACCESS-LEVEL-FULL) (err ERR-INVALID-ACCESS-LEVEL))
    (map-set patients
      { patient-id: caller }
      (merge patient-data {
        emergency-contact: emergency-contact,
        default-access-level: default-access-level,
        encrypted-metadata: encrypted-metadata
      })
    )
    (ok true)
  )
)

;; Adds a new medical record for a patient
(define-public (add-medical-record
                (patient-id principal)
                (record-id (string-utf8 36))
                (record-type uint)
                (encrypted-data (string-utf8 4096))
                (metadata (string-utf8 256)))
  (let
    (
      (provider tx-sender)
      (access-data (unwrap! (map-get? access-grants { patient-id: patient-id, provider-id: provider }) (err ERR-UNAUTHORIZED)))
      (record-key { patient-id: patient-id, record-id: record-id, record-type: record-type })
    )
    ;; Check authorization
    (asserts! (>= (get access-level access-data) ACCESS-LEVEL-STANDARD) (err ERR-UNAUTHORIZED))
    (asserts! (< (var-get current-block-height) (get expires-at access-data)) (err ERR-EXPIRED))
    (asserts! (or (is-none (map-get? medical-records record-key)) (get emergency-override access-data)) (err ERR-ALREADY-EXISTS))
    
    ;; Check record type restrictions if they exist
    (asserts! (is-eq (len (get record-type-restrictions access-data)) u0) (err ERR-UNAUTHORIZED))
    
    ;; Create record
    (map-set medical-records
      record-key
      {
        created-at: (var-get current-block-height),
        updated-at: (var-get current-block-height),
        provider-id: provider,
        encrypted-data: encrypted-data,
        metadata: metadata,
        is-active: true
      }
    )
    
    ;; Log access
    (add-access-log patient-id provider (some record-id) "add" (get access-level access-data) (get emergency-override access-data))
    
    (ok true)
  )
)

;; Updates an existing medical record
(define-public (update-medical-record
                (patient-id principal)
                (record-id (string-utf8 36))
                (record-type uint)
                (encrypted-data (string-utf8 4096))
                (metadata (string-utf8 256)))
  (let
    (
      (provider tx-sender)
      (access-data (unwrap! (map-get? access-grants { patient-id: patient-id, provider-id: provider }) (err ERR-UNAUTHORIZED)))
      (record-key { patient-id: patient-id, record-id: record-id, record-type: record-type })
      (existing-record (unwrap! (map-get? medical-records record-key) (err ERR-NOT-FOUND)))
    )
    ;; Check authorization
    (asserts! (>= (get access-level access-data) ACCESS-LEVEL-STANDARD) (err ERR-UNAUTHORIZED))
    (asserts! (< (var-get current-block-height) (get expires-at access-data)) (err ERR-EXPIRED))
    
    ;; Check record type restrictions if they exist
    (asserts! (is-eq (len (get record-type-restrictions access-data)) u0) (err ERR-UNAUTHORIZED))
    
    ;; Update record
    (map-set medical-records
      record-key
      (merge existing-record {
        updated-at: (var-get current-block-height),
        provider-id: provider,
        encrypted-data: encrypted-data,
        metadata: metadata
      })
    )
    
    ;; Log access
    (add-access-log patient-id provider (some record-id) "update" (get access-level access-data) (get emergency-override access-data))
    
    (ok true)
  )
)

;; Grants access to a provider
(define-public (grant-access
                (provider-id principal)
                (access-level uint)
                (expires-in uint) ;; Number of blocks until expiration
                (record-type-restrictions (list 20 uint)))
  (let
    (
      (patient tx-sender)
      (patient-data (unwrap! (map-get? patients { patient-id: patient }) (err ERR-NOT-FOUND)))
    )
    (asserts! (<= access-level ACCESS-LEVEL-FULL) (err ERR-INVALID-ACCESS-LEVEL))
    
    ;; Set access grant
    (map-set access-grants
      { patient-id: patient, provider-id: provider-id }
      {
        access-level: access-level,
        granted-at: (var-get current-block-height),
        expires-at: (+ (var-get current-block-height) expires-in),
        emergency-override: false,
        record-type-restrictions: record-type-restrictions
      }
    )
    
    ;; Log access grant
    (add-access-log patient provider-id none "grant" access-level false)
    
    (ok true)
  )
)

;; Revokes access from a provider
(define-public (revoke-access (provider-id principal))
  (let
    (
      (patient tx-sender)
      (access-data (unwrap! (map-get? access-grants { patient-id: patient, provider-id: provider-id }) (err ERR-NOT-FOUND)))
    )
    ;; Revoke access by setting expiry to current block
    (map-set access-grants
      { patient-id: patient, provider-id: provider-id }
      (merge access-data { expires-at: (var-get current-block-height) })
    )
    
    ;; Log access revocation
    (add-access-log patient provider-id none "revoke" (get access-level access-data) false)
    
    (ok true)
  )
)

;; Emergency access request (by provider)
(define-public (request-emergency-access 
                (patient-id principal)
                (justification (string-utf8 256)))
  (let
    (
      (provider tx-sender)
      (patient-data (unwrap! (map-get? patients { patient-id: patient-id }) (err ERR-NOT-FOUND)))
    )
    ;; Emergency access is temporary (100 blocks ~ 16.67 minutes)
    (map-set access-grants
      { patient-id: patient-id, provider-id: provider }
      {
        access-level: ACCESS-LEVEL-EMERGENCY,
        granted-at: (var-get current-block-height),
        expires-at: (+ (var-get current-block-height) u100),
        emergency-override: true,
        record-type-restrictions: (list)
      }
    )
    
    ;; Log emergency access
    (add-access-log patient-id provider none "emergency" ACCESS-LEVEL-EMERGENCY true)
    
    (ok true)
  )
)

;; Read only functions

;; Get patient information
(define-read-only (get-patient-info (patient-id principal))
  (map-get? patients { patient-id: patient-id })
)

;; Define a data variable to keep track of the current block height
(define-data-var current-block-height uint u0)

;; Get a medical record if authorized
(define-read-only (get-medical-record 
                  (patient-id principal)
                  (record-id (string-utf8 36))
                  (record-type uint))
  (let
    (
      (viewer tx-sender)
      (record-key { patient-id: patient-id, record-id: record-id, record-type: record-type })
    )
    (if (is-eq viewer patient-id)
      ;; Patient can always access their own records
      (map-get? medical-records record-key)
      ;; Check provider access
      (match (map-get? access-grants { patient-id: patient-id, provider-id: viewer })
        access-data (if (and 
                        (< (var-get current-block-height) (get expires-at access-data))
                        (>= (get access-level access-data) ACCESS-LEVEL-STANDARD))
                      ;; We can't log access in a read-only function, so we just return the record
                      (map-get? medical-records record-key)
                      none)
        none)
    )
  )
)

;; Check if a provider has access to a patient's records
(define-read-only (check-access (patient-id principal) (provider-id principal))
  (match (map-get? access-grants { patient-id: patient-id, provider-id: provider-id })
    access-data (if (< (var-get current-block-height) (get expires-at access-data))
                  (some (get access-level access-data))
                  none)
    none
  )
)

;; Get recent access logs for a patient
(define-read-only (get-patient-access-logs 
                  (patient-id principal) 
                  (start-index uint) 
                  (count uint))
  ;; Simplified version for demo - in a real implementation, we would filter logs
  ;; This just returns an empty list for now
  (list)
)

;; Private functions

;; Helper function to add access log
(define-private (add-access-log
                 (patient-id principal)
                 (provider-id principal)
                 (record-id (optional (string-utf8 36)))
                 (access-type (string-ascii 20))
                 (access-level uint)
                 (emergency-access bool))
  ;; Using a fixed log-id for simplicity
  (let
    (
      (log-id "00000000-0000-0000-0000-000000000000")
    )
    (map-set access-logs
      { log-id: log-id }
      {
        patient-id: patient-id,
        provider-id: provider-id,
        record-id: record-id,
        access-type: access-type,
        timestamp: (var-get current-block-height),
        access-level: access-level,
        emergency-access: emergency-access
      }
    )
    true
  )
)

;; Helper function to convert uint to string (simplified for demo)
(define-private (uint-to-string (value uint))
  (unwrap-panic (element-at (list 
    "0000000000000000000000000000000000" 
    "0000000000000000000000000000000001"
    "0000000000000000000000000000000002"
    "0000000000000000000000000000000003"
    "0000000000000000000000000000000004"
    "0000000000000000000000000000000005"
    "0000000000000000000000000000000006"
    "0000000000000000000000000000000007"
    "0000000000000000000000000000000008"
    "0000000000000000000000000000000009") value))
)

;; Helper function to convert principal to string (simplified)
(define-private (principal-to-string (value principal))
  "000000000000000000000000000000000000000000000000000000000000000000" ;; simplified - would be a proper conversion in real implementation
)

;; Helper function to get recent log IDs 
;; Note: this is a simplified implementation; in a real system this would be more sophisticated
(define-private (get-recent-log-ids (start-index uint) (count uint))
  ;; This is a placeholder - in a real implementation, you would need to maintain an index
  ;; of logs by timestamp or have another mechanism to retrieve logs efficiently
  (list)
)

