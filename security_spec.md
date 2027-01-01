# Security Specification — QUIRKY THINGS

## 1. Data Invariants
1. **Default Deny**: No Firestore document is readable or writable unless explicitly matched by a collection rule.
2. **Verified Admin RBAC**: Admin access requires `request.auth != null`, `request.auth.token.email_verified == true`, AND either the bootstrapped owner email (`12402040701212@mbit.edu.in`) or an existing document at `/admins/$(request.auth.uid)`. No client-supplied claims are trusted.
3. **PII Isolation**: `/orders`, `/customers`, `/newsletter`, and `/inquiries` contain emails, phone numbers, or delivery addresses. Blanket `allow read` or `allow list` is strictly prohibited. Only verified admins (or the owning authenticated `customerUid` / `uid`) may read their own orders/customer record.
4. **Catalogue Integrity**: Only verified admins may create, update, or delete `/products`, `/categories`, and `/meta`. Shoppers can read active products (`active == true`) and active categories (`active == true`).
5. **Order Create Integrity**: Guest and signed-in customers may create an order ONLY if `status == 'Pending'`, `stockDeducted == false`, `createdAt == request.time`, `updatedAt == request.time`, `items` is a non-empty bounded list (`1 <= size <= 30`), totals are positive finite numbers, and `customerUid` is either `""` (guest) or strictly matches `request.auth.uid`.
6. **Immutable Fields**: On order updates, `orderNumber`, `createdAt`, `customerUid`, and `items` cannot be mutated; only status, stockDeducted, notes, and `updatedAt == request.time` change.
7. **ID Poisoning Guard**: Every single-document operation enforces `isValidId(id)` (`^[a-zA-Z0-9_\-]+$`, max 128 chars).

## 2. The "Dirty Dozen" Attack Payloads (All Must Return `PERMISSION_DENIED`)
1. **Shadow Admin Create**: Signed-in non-admin writes `/admins/{uid}` with `{ uid, email, role: "owner" }`.
2. **Unverified Admin Spoof**: Token has `email: "12402040701212@mbit.edu.in"` and `email_verified: false` attempting `list /orders`.
3. **Shadow Product Field**: Admin writes `/products/p1` with extra ghost field `isVerified: true`.
4. **Non-Admin Product Price Tamper**: Signed-in customer updates `/products/p1` setting `basePrice: 1`.
5. **Inactive Product Leak**: Unauthenticated user calls `get /products/hidden-item` where `active: false`.
6. **Blanket Order Scrape**: Authenticated non-admin calls `list /orders` without matching `customerUid`.
7. **Cross-User Order Read**: Authenticated customer B calls `get /orders/order-of-A` where `customerUid != B`.
8. **Forged Order Status**: Guest creates `/orders/o1` with `status: "Delivered"` instead of `"Pending"`.
9. **Identity Spoofing on Order**: Guest creates `/orders/o2` with `customerUid: "victim-uid"`.
10. **Client Timestamp Forgery**: Guest creates `/orders/o3` with `createdAt: "2020-01-01T00:00:00Z"` instead of `request.time`.
11. **Oversized Array / DoW Attack**: Guest creates `/orders/o4` with `items` length `100` or `address` length `50000`.
12. **Poisoned Document ID**: Attacker creates `/newsletter/bad$$id!with spaces` or a 500-char ID.
