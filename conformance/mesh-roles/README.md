# Mesh roles v1

The optional signed v4 device body field `h` is a CBOR map of up to eight
distinct text role names to unsigned 64-bit integers. Names match
`[a-z0-9][a-z0-9._-]{0,47}`. Zero offers a role. A positive acquisition ID
also claims it while ready. A new acquisition uses a fresh ID. No entry
withdraws both. Operators cannot volunteer.

For a vacancy or a conflict between equally established ready holders,
prefer the lexicographically greatest SHA-256 digest of
`wendy-role-v1`, NUL, tenant UUID bytes, ASCII role, NUL and device UUID
bytes. Break ties with the greater device UUID. Never preempt a lone
holder for rank. Confirm the exact competing run over an authenticated
mesh connection before yielding. Only the responder measures its age.
