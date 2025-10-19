;; CertifyHub - Decentralized Credential & Certification Verification
;; Tamper-proof digital credentials with verification tracking

;; Data storage
(define-map institution-profiles principal {
  active: bool,
  credentials-issued: uint,
  credentials-revoked: uint,
  verification-count: uint,
  reputation-score: uint,
  registered-at: uint
})

(define-map issued-credentials uint {
  issuer: principal,
  recipient: principal,
  credential-type: (string-ascii 64),
  issue-date: uint,
  expiration-date: uint,
  credential-hash: (string-ascii 128),
  status: (string-ascii 32),
  verification-count: uint
})

(define-map verification-logs {credential-id: uint, verifier: principal} {
  verified: bool,
  verification-date: uint,
  authenticity-confirmed: bool
})

(define-map credential-metadata uint {
  issuer-name: (string-ascii 64),
  recipient-name: (string-ascii 64),
  achievement-description: (string-ascii 256),
  grade-or-score: (string-ascii 32)
})

;; Constants
(define-constant ERR_NOT_AUTHORIZED (err u500))
(define-constant ERR_INVALID_PARAMS (err u501))
(define-constant ERR_INSTITUTION_NOT_FOUND (err u502))
(define-constant ERR_CREDENTIAL_NOT_FOUND (err u503))
(define-constant ERR_ALREADY_REGISTERED (err u504))
(define-constant ERR_INVALID_PRINCIPAL (err u505))
(define-constant ERR_CREDENTIAL_EXPIRED (err u506))
(define-constant ERR_CREDENTIAL_REVOKED (err u507))
(define-constant ERR_ALREADY_VERIFIED (err u508))

(define-constant ZERO_ADDRESS 'SP000000000000000000002Q6VF78)
(define-constant MIN_CREDENTIAL_VALIDITY u2592000)
(define-constant MAX_CREDENTIALS_PER_RECIPIENT u100)
(define-constant MIN_REPUTATION_SCORE u0)
(define-constant MAX_REPUTATION_SCORE u10000)

;; Data variables
(define-data-var contract-owner principal tx-sender)
(define-data-var next-credential-id uint u1)
(define-data-var issuance-fee-percent uint u1)
(define-data-var issuance-balance uint u0)

;; Admin functions
(define-public (set-contract-owner (new-owner principal))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-owner)) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-owner ZERO_ADDRESS)) ERR_INVALID_PRINCIPAL)
    (ok (var-set contract-owner new-owner))))

(define-public (set-issuance-fee (new-fee uint))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-owner)) ERR_NOT_AUTHORIZED)
    (asserts! (<= new-fee u5) ERR_INVALID_PARAMS)
    (ok (var-set issuance-fee-percent new-fee))))

;; Institution functions
(define-public (register-institution)
  (begin
    (asserts! (is-none (map-get? institution-profiles tx-sender)) ERR_ALREADY_REGISTERED)
    (ok (map-set institution-profiles tx-sender {
      active: true,
      credentials-issued: u0,
      credentials-revoked: u0,
      verification-count: u0,
      reputation-score: u1000,
      registered-at: u0
    }))))

(define-public (deactivate-institution)
  (let ((institution (unwrap! (map-get? institution-profiles tx-sender) ERR_INSTITUTION_NOT_FOUND)))
    (ok (map-set institution-profiles tx-sender (merge institution {active: false})))))

(define-public (reactivate-institution)
  (let ((institution (unwrap! (map-get? institution-profiles tx-sender) ERR_INSTITUTION_NOT_FOUND)))
    (ok (map-set institution-profiles tx-sender (merge institution {active: true})))))

;; Credential issuance functions
(define-public (issue-credential (recipient principal) (credential-type (string-ascii 64)) (expiration-days uint) (credential-hash (string-ascii 128)))
  (let (
    (institution (unwrap! (map-get? institution-profiles tx-sender) ERR_INSTITUTION_NOT_FOUND))
    (credential-id (var-get next-credential-id))
  )
    (asserts! (get active institution) ERR_INSTITUTION_NOT_FOUND)
    (asserts! (not (is-eq recipient ZERO_ADDRESS)) ERR_INVALID_PRINCIPAL)
    (asserts! (> (len credential-type) u0) ERR_INVALID_PARAMS)
    (asserts! (> (len credential-hash) u0) ERR_INVALID_PARAMS)
    (asserts! (>= expiration-days u30) ERR_INVALID_PARAMS)
    
    (map-set issued-credentials credential-id {
      issuer: tx-sender,
      recipient: recipient,
      credential-type: credential-type,
      issue-date: u0,
      expiration-date: (+ u0 (* expiration-days u86400)),
      credential-hash: credential-hash,
      status: "active",
      verification-count: u0
    })
    
    (map-set institution-profiles tx-sender (merge institution {
      credentials-issued: (+ (get credentials-issued institution) u1)
    }))
    
    (var-set next-credential-id (+ credential-id u1))
    (ok credential-id)))

(define-public (add-credential-metadata (credential-id uint) (issuer-name (string-ascii 64)) (recipient-name (string-ascii 64)) (achievement-description (string-ascii 256)) (grade-or-score (string-ascii 32)))
  (let ((credential (unwrap! (map-get? issued-credentials credential-id) ERR_CREDENTIAL_NOT_FOUND)))
    (asserts! (is-eq tx-sender (get issuer credential)) ERR_NOT_AUTHORIZED)
    (asserts! (> (len issuer-name) u0) ERR_INVALID_PARAMS)
    (asserts! (> (len recipient-name) u0) ERR_INVALID_PARAMS)
    
    (ok (map-set credential-metadata credential-id {
      issuer-name: issuer-name,
      recipient-name: recipient-name,
      achievement-description: achievement-description,
      grade-or-score: grade-or-score
    }))))

(define-public (revoke-credential (credential-id uint))
  (let (
    (credential (unwrap! (map-get? issued-credentials credential-id) ERR_CREDENTIAL_NOT_FOUND))
    (institution (unwrap! (map-get? institution-profiles (get issuer credential)) ERR_INSTITUTION_NOT_FOUND))
  )
    (asserts! (is-eq tx-sender (get issuer credential)) ERR_NOT_AUTHORIZED)
    (asserts! (is-eq (get status credential) "active") ERR_INVALID_PARAMS)
    
    (map-set issued-credentials credential-id (merge credential {status: "revoked"}))
    
    (map-set institution-profiles (get issuer credential) (merge institution {
      credentials-revoked: (+ (get credentials-revoked institution) u1)
    }))
    
    (ok true)))

;; Verification functions
(define-public (verify-credential (credential-id uint))
  (let (
    (credential (unwrap! (map-get? issued-credentials credential-id) ERR_CREDENTIAL_NOT_FOUND))
    (institution (unwrap! (map-get? institution-profiles (get issuer credential)) ERR_INSTITUTION_NOT_FOUND))
  )
    (asserts! (is-eq (get status credential) "active") ERR_CREDENTIAL_REVOKED)
    (asserts! (is-none (map-get? verification-logs {credential-id: credential-id, verifier: tx-sender})) ERR_ALREADY_VERIFIED)
    
    (map-set verification-logs {credential-id: credential-id, verifier: tx-sender} {
      verified: true,
      verification-date: u0,
      authenticity-confirmed: true
    })
    
    (map-set issued-credentials credential-id (merge credential {
      verification-count: (+ (get verification-count credential) u1)
    }))
    
    (map-set institution-profiles (get issuer credential) (merge institution {
      verification-count: (+ (get verification-count institution) u1)
    }))
    
    (ok true)))

(define-public (withdraw-issuance-fees)
  (begin
    (asserts! (is-eq tx-sender (var-get contract-owner)) ERR_NOT_AUTHORIZED)
    (let ((amount (var-get issuance-balance)))
      (asserts! (> amount u0) ERR_INVALID_PARAMS)
      
      (try! (as-contract (stx-transfer? amount tx-sender (var-get contract-owner))))
      
      (var-set issuance-balance u0)
      
      (ok amount))))

;; Read-only functions
(define-read-only (get-institution-profile (institution principal))
  (map-get? institution-profiles institution))

(define-read-only (get-issued-credential (credential-id uint))
  (map-get? issued-credentials credential-id))

(define-read-only (get-credential-metadata (credential-id uint))
  (map-get? credential-metadata credential-id))

(define-read-only (get-verification-log (credential-id uint) (verifier principal))
  (map-get? verification-logs {credential-id: credential-id, verifier: verifier}))

(define-read-only (get-issuance-fee)
  (var-get issuance-fee-percent))

(define-read-only (get-issuance-balance)
  (var-get issuance-balance))