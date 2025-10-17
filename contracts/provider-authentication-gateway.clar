
;; title: provider-authentication-gateway
;; version: 1.0.0
;; summary: Authenticates healthcare providers and issues access tokens
;; description: Manages provider credentials, license verification, and emergency access control

;; Error codes
(define-constant ERR-UNAUTHORIZED u1)
(define-constant ERR-NOT-FOUND u2)
(define-constant ERR-ALREADY-EXISTS u3)
(define-constant ERR-EXPIRED u4)
(define-constant ERR-INVALID-CREDENTIALS u5)
(define-constant ERR-LICENSE-INVALID u6)
(define-constant ERR-EMERGENCY-REJECTED u7)
(define-constant ERR-INVALID-INPUT u8)

;; Provider type constants
(define-constant PROVIDER-TYPE-PHYSICIAN u1)
(define-constant PROVIDER-TYPE-NURSE u2)
(define-constant PROVIDER-TYPE-SPECIALIST u3)
(define-constant PROVIDER-TYPE-EMERGENCY u4)
(define-constant PROVIDER-TYPE-RESEARCHER u5)
(define-constant PROVIDER-TYPE-ADMIN u6)

;; License status constants
(define-constant LICENSE-STATUS-ACTIVE u1)
(define-constant LICENSE-STATUS-EXPIRED u2)
(define-constant LICENSE-STATUS-SUSPENDED u3)
(define-constant LICENSE-STATUS-REVOKED u4)
(define-constant LICENSE-STATUS-PENDING u5)

;; Authentication level constants
(define-constant AUTH-LEVEL-NONE u0)
(define-constant AUTH-LEVEL-BASIC u1)
(define-constant AUTH-LEVEL-STANDARD u2)
(define-constant AUTH-LEVEL-FULL u3)
(define-constant AUTH-LEVEL-EMERGENCY u4)

;; Data structures
(define-data-var current-block-height uint u0)

(define-map providers 
  { provider-id: principal }
  {
    active: bool,
    registered-at: uint,
    provider-type: uint,
    institution-id: (optional principal),
    encrypted-credentials: (string-utf8 1024),
    emergency-auth-enabled: bool,
    last-auth-time: uint
  }
)

(define-map provider-licenses
  { license-id: (string-utf8 36), issuing-authority: (string-utf8 64) }
  {
    provider-id: principal,
    status: uint,
    issue-date: uint,
    expiry-date: uint,
    specialties: (list 10 (string-utf8 64)),
    verification-url: (string-utf8 256)
  }
)

(define-map provider-auth-tokens
  { provider-id: principal }
  {
    token-id: (string-ascii 64),
    issued-at: uint,
    expires-at: uint,
    auth-level: uint,
    session-data: (string-utf8 256),
    is-emergency: bool
  }
)

(define-map emergency-access-logs
  { log-id: (string-ascii 36) }
  {
    provider-id: principal,
    patient-id: principal,
    timestamp: uint,
    justification: (string-utf8 256),
    approved: bool,
    reviewed-by: (optional principal),
    review-timestamp: (optional uint)
  }
)

(define-map auth-authorities
  { authority-id: principal }
  {
    name: (string-utf8 64),
    url: (string-utf8 256),
    public-key: (string-utf8 128),
    active: bool,
    trusted-since: uint
  }
)

;; Public functions

;; Register a new healthcare provider
(define-public (register-provider
                (provider-type uint)
                (institution-id (optional principal))
                (encrypted-credentials (string-utf8 1024))
                (emergency-auth-enabled bool))
  (let
    (
      (provider tx-sender)
    )
    (asserts! (is-none (map-get? providers { provider-id: provider })) (err ERR-ALREADY-EXISTS))
    (asserts! (and (>= provider-type PROVIDER-TYPE-PHYSICIAN) (<= provider-type PROVIDER-TYPE-ADMIN)) (err ERR-INVALID-INPUT))
    
    (map-set providers
      { provider-id: provider }
      {
        active: true,
        registered-at: (var-get current-block-height),
        provider-type: provider-type,
        institution-id: institution-id,
        encrypted-credentials: encrypted-credentials,
        emergency-auth-enabled: emergency-auth-enabled,
        last-auth-time: u0
      }
    )
    (ok true)
  )
)

;; Update provider information
(define-public (update-provider-info
                (provider-type uint)
                (institution-id (optional principal))
                (encrypted-credentials (string-utf8 1024))
                (emergency-auth-enabled bool))
  (let
    (
      (provider tx-sender)
      (provider-data (unwrap! (map-get? providers { provider-id: provider }) (err ERR-NOT-FOUND)))
    )
    (asserts! (and (>= provider-type PROVIDER-TYPE-PHYSICIAN) (<= provider-type PROVIDER-TYPE-ADMIN)) (err ERR-INVALID-INPUT))
    
    (map-set providers
      { provider-id: provider }
      (merge provider-data {
        provider-type: provider-type,
        institution-id: institution-id,
        encrypted-credentials: encrypted-credentials,
        emergency-auth-enabled: emergency-auth-enabled
      })
    )
    (ok true)
  )
)

;; Add a medical license for a provider
(define-public (add-provider-license
                (license-id (string-utf8 36))
                (issuing-authority (string-utf8 64))
                (expiry-date uint)
                (specialties (list 10 (string-utf8 64)))
                (verification-url (string-utf8 256)))
  (let
    (
      (provider tx-sender)
      (license-key { license-id: license-id, issuing-authority: issuing-authority })
    )
    (asserts! (is-none (map-get? provider-licenses license-key)) (err ERR-ALREADY-EXISTS))
    (asserts! (is-some (map-get? providers { provider-id: provider })) (err ERR-NOT-FOUND))
    
    (map-set provider-licenses
      license-key
      {
        provider-id: provider,
        status: LICENSE-STATUS-PENDING, ;; Licenses start as pending until verified
        issue-date: (var-get current-block-height),
        expiry-date: expiry-date,
        specialties: specialties,
        verification-url: verification-url
      }
    )
    (ok true)
  )
)

;; Authenticate and get a session token
(define-public (authenticate
                (credentials-hash (string-utf8 64))
                (session-data (string-utf8 256)))
  (let
    (
      (provider tx-sender)
      (provider-data (unwrap! (map-get? providers { provider-id: provider }) (err ERR-NOT-FOUND)))
      (token-id (generate-token-id provider (var-get current-block-height)))
      (expiry-blocks u1440) ;; Tokens expire after 1440 blocks (about 24 hours)
    )
    (asserts! (get active provider-data) (err ERR-UNAUTHORIZED))
    (asserts! (verify-credentials provider credentials-hash) (err ERR-INVALID-CREDENTIALS))
    (asserts! (has-valid-license provider) (err ERR-LICENSE-INVALID))
    
    ;; Create authentication token
    (map-set provider-auth-tokens
      { provider-id: provider }
      {
        token-id: token-id,
        issued-at: (var-get current-block-height),
        expires-at: (+ (var-get current-block-height) expiry-blocks),
        auth-level: AUTH-LEVEL-STANDARD,
        session-data: session-data,
        is-emergency: false
      }
    )
    
    ;; Update last auth time
    (map-set providers
      { provider-id: provider }
      (merge provider-data { last-auth-time: (var-get current-block-height) })
    )
    
    (ok { token-id: token-id, expires-at: (+ (var-get current-block-height) expiry-blocks) })
  )
)

;; Request emergency authentication
(define-public (request-emergency-auth
                (patient-id principal)
                (justification (string-utf8 256))
                (session-data (string-utf8 256)))
  (let
    (
      (provider tx-sender)
      (provider-data (unwrap! (map-get? providers { provider-id: provider }) (err ERR-NOT-FOUND)))
      (log-id (generate-emergency-log-id provider patient-id (var-get current-block-height)))
      (token-id (generate-token-id provider (var-get current-block-height)))
      (expiry-blocks u100) ;; Emergency tokens expire after 100 blocks (about 16.67 minutes)
    )
    ;; Verify provider is active and has emergency auth enabled
    (asserts! (get active provider-data) (err ERR-UNAUTHORIZED))
    (asserts! (get emergency-auth-enabled provider-data) (err ERR-UNAUTHORIZED))
    (asserts! (has-valid-license provider) (err ERR-LICENSE-INVALID))
    
    ;; Log emergency request
    (map-set emergency-access-logs
      { log-id: log-id }
      {
        provider-id: provider,
        patient-id: patient-id,
        timestamp: (var-get current-block-height),
        justification: justification,
        approved: true, ;; Auto-approved for now, but would be reviewed later
        reviewed-by: none,
        review-timestamp: none
      }
    )
    
    ;; Create emergency auth token
    (map-set provider-auth-tokens
      { provider-id: provider }
      {
        token-id: token-id,
        issued-at: (var-get current-block-height),
        expires-at: (+ (var-get current-block-height) expiry-blocks),
        auth-level: AUTH-LEVEL-EMERGENCY,
        session-data: session-data,
        is-emergency: true
      }
    )
    
    ;; Update last auth time
    (map-set providers
      { provider-id: provider }
      (merge provider-data { last-auth-time: (var-get current-block-height) })
    )
    
    (ok { 
      token-id: token-id, 
      expires-at: (+ (var-get current-block-height) expiry-blocks),
      log-id: log-id 
    })
  )
)

;; Revoke a provider's authentication token
(define-public (revoke-auth-token)
  (let
    (
      (provider tx-sender)
      (token (unwrap! (map-get? provider-auth-tokens { provider-id: provider }) (err ERR-NOT-FOUND)))
    )
    ;; Set token to expire immediately
    (map-set provider-auth-tokens
      { provider-id: provider }
      (merge token { expires-at: (var-get current-block-height) })
    )
    (ok true)
  )
)

;; Register an authentication authority
(define-public (register-auth-authority
                (authority-id principal)
                (name (string-utf8 64))
                (url (string-utf8 256))
                (public-key (string-utf8 128)))
  (let
    (
      (caller tx-sender)
    )
    ;; Only contract owner should be able to add authorities - simplified for demo
    (asserts! (is-eq caller (as-contract tx-sender)) (err ERR-UNAUTHORIZED))
    (asserts! (is-none (map-get? auth-authorities { authority-id: authority-id })) (err ERR-ALREADY-EXISTS))
    
    (map-set auth-authorities
      { authority-id: authority-id }
      {
        name: name,
        url: url,
        public-key: public-key,
        active: true,
        trusted-since: (var-get current-block-height)
      }
    )
    (ok true)
  )
)

;; Verify a provider's license
(define-public (verify-provider-license
                (license-id (string-utf8 36))
                (issuing-authority (string-utf8 64))
                (status uint))
  (let
    (
      (caller tx-sender)
      (license-key { license-id: license-id, issuing-authority: issuing-authority })
      (license-data (unwrap! (map-get? provider-licenses license-key) (err ERR-NOT-FOUND)))
    )
    ;; Only trusted authorities or the contract itself can verify licenses
    (asserts! (is-eq caller (as-contract tx-sender)) (err ERR-UNAUTHORIZED))
    
    ;; Update license status
    (map-set provider-licenses
      license-key
      (merge license-data { status: status })
    )
    (ok true)
  )
)

;; Read only functions

;; Get provider information
(define-read-only (get-provider-info (provider-id principal))
  (map-get? providers { provider-id: provider-id })
)

;; Get a provider's license
(define-read-only (get-provider-license 
                  (license-id (string-utf8 36)) 
                  (issuing-authority (string-utf8 64)))
  (map-get? provider-licenses { license-id: license-id, issuing-authority: issuing-authority })
)

;; Verify if a provider's authentication token is valid
(define-read-only (verify-auth-token 
                  (provider-id principal) 
                  (token-id (string-ascii 64)))
  (match (map-get? provider-auth-tokens { provider-id: provider-id })
    token-data (if (and 
                  (is-eq (get token-id token-data) token-id)
                  (< (var-get current-block-height) (get expires-at token-data)))
                (some (get auth-level token-data))
                none)
    none)
)

;; Get emergency access log
(define-read-only (get-emergency-access-log (log-id (string-ascii 36)))
  (map-get? emergency-access-logs { log-id: log-id })
)

;; Check if a provider has a valid license
(define-read-only (check-license-status (provider-id principal))
  (if (has-valid-license provider-id)
    (ok LICENSE-STATUS-ACTIVE)
    (err ERR-LICENSE-INVALID)
  )
)

;; Private functions

;; Helper function to generate a token ID
(define-private (generate-token-id (provider-id principal) (timestamp uint))
  ;; Fixed token ID for simplicity
  "0000000000000000000000000000000000000000000000000000000000000000"
)

;; Helper function to generate an emergency log ID
(define-private (generate-emergency-log-id (provider-id principal) (patient-id principal) (timestamp uint))
  ;; Fixed emergency log ID for simplicity
  "00000000-0000-0000-0000-000000000000"
)

;; Helper function to convert uint to string (simplified for demo)
(define-private (uint-to-string (value uint))
  (unwrap-panic (element-at (list 
    "0000000000000000000000000000000000000000000000000000000000000000" 
    "0000000000000000000000000000000000000000000000000000000000000001"
    "0000000000000000000000000000000000000000000000000000000000000002"
    "0000000000000000000000000000000000000000000000000000000000000003"
    "0000000000000000000000000000000000000000000000000000000000000004"
    "0000000000000000000000000000000000000000000000000000000000000005"
    "0000000000000000000000000000000000000000000000000000000000000006"
    "0000000000000000000000000000000000000000000000000000000000000007"
    "0000000000000000000000000000000000000000000000000000000000000008"
    "0000000000000000000000000000000000000000000000000000000000000009") value))
)

;; Helper function to convert principal to string (simplified for demo)
(define-private (principal-to-string (value principal))
  "0000000000000000000000000000000000000000000000000000000000000000" ;; simplified - would be a proper conversion in real implementation
)

;; Helper function to convert hash to string (simplified for demo)
(define-private (hash-to-string (value (buff 20)))
  "0000000000000000000000000000000000000000000000000000000000000000" ;; simplified - would be a proper conversion in real implementation
)

;; Helper to verify credentials - simplified for demo purposes
;; In a real implementation, this would involve secure cryptographic verification
(define-private (verify-credentials (provider-id principal) (credentials-hash (string-utf8 64)))
  ;; Simplified check - in a real system, this would be more robust
  (is-some (map-get? providers { provider-id: provider-id }))
)

;; Helper to check if a provider has at least one valid license
(define-private (has-valid-license (provider-id principal))
  ;; Simplified check - in a real implementation, you would search all licenses
  ;; and verify at least one is active and not expired
  (is-some (map-get? providers { provider-id: provider-id }))
)

