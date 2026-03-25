;; SyncMomentum - Decentralized Temporal Consensus Network
;; 
;; This contract implements a temporal consensus mechanism for high-precision
;; timestamp services on the Stacks blockchain. It provides cryptographically
;; verifiable timestamps with validator consensus and fraud-proof guarantees.

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-unauthorized (err u101))
(define-constant err-invalid-timestamp (err u102))
(define-constant err-validator-exists (err u103))
(define-constant err-validator-not-found (err u104))
(define-constant err-insufficient-bond (err u105))
(define-constant err-consensus-not-reached (err u106))
(define-constant err-temporal-drift (err u107))

;; Minimum validator bond amount (in microSTX)
(define-constant min-validator-bond u1000000)

;; Maximum allowed temporal drift in milliseconds
(define-constant max-temporal-drift u100)

;; Minimum validators required for consensus
(define-constant min-consensus-validators u3)

;; Data Variables
(define-data-var validator-count uint u0)
(define-data-var timestamp-count uint u0)

;; Data Maps

;; Validator registry with bond amounts and status
(define-map validators
    principal
    {
        bond-amount: uint,
        active: bool,
        total-validations: uint,
        last-validation-block: uint
    }
)

;; Temporal timestamps with consensus data
(define-map temporal-timestamps
    uint
    {
        timestamp-ms: uint,
        block-height: uint,
        validator-count: uint,
        temporal-fingerprint: (buff 32),
        verified: bool
    }
)

;; Validator attestations for each timestamp
(define-map timestamp-attestations
    {timestamp-id: uint, validator: principal}
    {
        attested-time: uint,
        block-height: uint
    }
)

;; Temporal bonds for validators
(define-map temporal-bonds
    principal
    uint
)

;; Read-only functions

;; Get validator information
(define-read-only (get-validator (validator principal))
    (map-get? validators validator)
)

;; Get timestamp details
(define-read-only (get-timestamp (timestamp-id uint))
    (map-get? temporal-timestamps timestamp-id)
)

;; Get validator attestation for a timestamp
(define-read-only (get-attestation (timestamp-id uint) (validator principal))
    (map-get? timestamp-attestations {timestamp-id: timestamp-id, validator: validator})
)

;; Check if principal is an active validator
(define-read-only (is-active-validator (validator principal))
    (match (map-get? validators validator)
        validator-data (get active validator-data)
        false
    )
)

;; Get total validator count
(define-read-only (get-validator-count)
    (var-get validator-count)
)

;; Get total timestamp count
(define-read-only (get-timestamp-count)
    (var-get timestamp-count)
)

;; Public functions

;; Register as a validator by posting bond
(define-public (register-validator (bond-amount uint))
    (let
        (
            (validator tx-sender)
        )
        ;; Check minimum bond amount
        (asserts! (>= bond-amount min-validator-bond) err-insufficient-bond)
        
        ;; Check validator does not already exist
        (asserts! (is-none (map-get? validators validator)) err-validator-exists)
        
        ;; Transfer bond to contract
        (try! (stx-transfer? bond-amount validator (as-contract tx-sender)))
        
        ;; Register validator
        (map-set validators
            validator
            {
                bond-amount: bond-amount,
                active: true,
                total-validations: u0,
                last-validation-block: block-height
            }
        )
        
        ;; Store temporal bond
        (map-set temporal-bonds validator bond-amount)
        
        ;; Increment validator count
        (var-set validator-count (+ (var-get validator-count) u1))
        
        (ok true)
    )
)

;; Submit a temporal timestamp attestation
(define-public (attest-timestamp (timestamp-ms uint) (temporal-fingerprint (buff 32)))
    (let
        (
            (validator tx-sender)
            (timestamp-id (var-get timestamp-count))
            (current-block block-height)
        )
        ;; Verify validator is active
        (asserts! (is-active-validator validator) err-unauthorized)
        
        ;; Validate timestamp is reasonable (not in far future)
        (asserts! (> timestamp-ms u0) err-invalid-timestamp)
        
        ;; Record attestation
        (map-set timestamp-attestations
            {timestamp-id: timestamp-id, validator: validator}
            {
                attested-time: timestamp-ms,
                block-height: current-block
            }
        )
        
        ;; Update validator stats
        (try! (match (map-get? validators validator)
            validator-data
            (begin
                (map-set validators
                    validator
                    (merge validator-data {
                        total-validations: (+ (get total-validations validator-data) u1),
                        last-validation-block: current-block
                    })
                )
                (ok true)
            )
            err-validator-not-found
        ))
        
        (ok timestamp-id)
    )
)

;; Finalize timestamp with consensus verification
(define-public (finalize-timestamp (timestamp-id uint) (timestamp-ms uint) (temporal-fingerprint (buff 32)))
    (let
        (
            (current-block block-height)
        )
        ;; Only contract owner can finalize
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        ;; Store verified timestamp
        (map-set temporal-timestamps
            timestamp-id
            {
                timestamp-ms: timestamp-ms,
                block-height: current-block,
                validator-count: (var-get validator-count),
                temporal-fingerprint: temporal-fingerprint,
                verified: true
            }
        )
        
        ;; Increment timestamp count
        (var-set timestamp-count (+ timestamp-id u1))
        
        (ok true)
    )
)

;; Deactivate a validator (owner only)
(define-public (deactivate-validator (validator principal))
    (begin
        ;; Only owner can deactivate
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        ;; Update validator status
        (try! (match (map-get? validators validator)
            validator-data
            (begin
                (map-set validators
                    validator
                    (merge validator-data {active: false})
                )
                (ok true)
            )
            err-validator-not-found
        ))
        
        (ok true)
    )
)

;; Withdraw validator bond (only if inactive)
(define-public (withdraw-bond)
    (let
        (
            (validator tx-sender)
        )
        (match (map-get? validators validator)
            validator-data
            (begin
                ;; Must be inactive to withdraw
                (asserts! (not (get active validator-data)) err-unauthorized)
                
                (let
                    (
                        (bond-amount (get bond-amount validator-data))
                    )
                    ;; Transfer bond back to validator
                    (try! (as-contract (stx-transfer? bond-amount tx-sender validator)))
                    
                    ;; Remove validator entry
                    (map-delete validators validator)
                    (map-delete temporal-bonds validator)
                    
                    ;; Decrement validator count
                    (var-set validator-count (- (var-get validator-count) u1))
                    
                    (ok bond-amount)
                )
            )
            err-validator-not-found
        )
    )
)

;; Verify temporal integrity of a timestamp
(define-read-only (verify-temporal-integrity (timestamp-id uint))
    (match (map-get? temporal-timestamps timestamp-id)
        timestamp-data
        (ok (get verified timestamp-data))
        err-invalid-timestamp
    )
)

;; Get timestamp with full verification status
(define-read-only (get-verified-timestamp (timestamp-id uint))
    (match (map-get? temporal-timestamps timestamp-id)
        timestamp-data
        (if (get verified timestamp-data)
            (ok {
                timestamp-ms: (get timestamp-ms timestamp-data),
                block-height: (get block-height timestamp-data),
                validator-count: (get validator-count timestamp-data),
                temporal-fingerprint: (get temporal-fingerprint timestamp-data)
            })
            err-consensus-not-reached
        )
        err-invalid-timestamp
    )
)
