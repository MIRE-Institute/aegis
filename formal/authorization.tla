---- MODULE authorization ----
\* Bounded model of Aegis family authorization.
\* This is a specification of the predicate. It is not a proof of the Rust
\* implementation and not a proof of the signature schemes.
\* TLC is not bundled in this repository. The executable counterpart is
\* aegis-testkit's exhaustive subset check.

EXTENDS Integers, FiniteSets

Families == {"lattice", "hash", "other"}

\* A policy is a set of families plus a threshold.
\* authorized(P, T, S) is true when S is a set of distinct members of P
\* and Cardinality(S) >= T. Duplicate families cannot be represented because
\* S is a set.

Authorized(policy, threshold, signed) ==
    /\ signed \subseteq policy
    /\ Cardinality(signed) >= threshold

\* 2-of-2 launch policy.
Launch == {"lattice", "hash"}

\* Adversary forges exactly the compromised set, and only those families.
Theft(policy, threshold, compromised) ==
    Authorized(policy, threshold, compromised \cap policy)

\* Honest signers can use every family that is not unavailable.
Available(policy, threshold, unavailable) ==
    Authorized(policy, threshold, policy \ unavailable)

THEOREM LaunchForgery ==
    /\ ~ Theft(Launch, 2, {"lattice"})
    /\ ~ Theft(Launch, 2, {"hash"})
    /\ Theft(Launch, 2, Launch)

THEOREM LaunchAvailability ==
    /\ ~ Available(Launch, 2, {"lattice"})
    /\ ~ Available(Launch, 2, {"hash"})
    /\ Available(Launch, 2, {})

\* Abstract third family. Not accepted by protocol version 1.
Three == {"lattice", "hash", "other"}

THEOREM ThreeFault ==
    /\ ~ Theft(Three, 2, {"lattice"})
    /\ Available(Three, 2, {"lattice"})
    /\ Theft(Three, 2, {"lattice", "hash"})

====
