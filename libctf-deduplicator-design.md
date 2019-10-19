# Grouping

The fundamental operation of the deduplicator, applied multiple times in
different contexts.

This operation takes a set of input dictionaries containing input types and an
empty output dictionary in which types will eventually be emitted and in which
state is stored, and partitions the set into *unconflicting* and *conflicting*
types.  Unconflicting types roughly correspond to shared types: types with an
unambiguous definition across the input set: all the types they reference are
also unambiguously defined.  It also makes it possible for the output phase to
elide forwards into their corresponding structures/unions/enums where doing so
is unambiguous.

Here's how to group a set of dictionaries:

 * compute the *forward-equivalent hash* of each type in the inputs.  This is a
   recursive hash of this type and all types it recursively references, except
   that whenever a reference to a structure, union or enum is found, it is
   hashed as if it were a forward (a hash of type kind and name) even if it is
   an actual struct/union/enum. We remember this hash in ctf_dedup_type_hashed
   in the output (at this stage, as a pure optimization to speed up hashing of
   other things that cite the same type: it is not otherwise used), and in a
   simple mapping of FE-hash -> set of (input dict, type ID) in the output (the
   input dicts and type IDs are packed together for storage in a single hash
   key/value, and all the hashes are stored in an atoms table, but that is
   merely an implementation detail).  We will refill this later with real
   hashes, at which point it will correspond 1:1 with real types in the output:
   so we'll call it the "output mapping", ctf_dedup_output_mapping.

   For all root-visible types with names, remember the mapping from name of type
   in the appropriate CTF namespace -> list of FE-hash value, in
   ctf_dedup_name_hashes.

 * Go through ctf_dedup_name_hashes for all CTF namespaces in turn.  Any name
   with many FE hashes associated with it is necessarily ambiguous: mark all but
   the most common FE hash as conflicting, and remember the mapping from type ID
   to hash value ID for this type, so we can check if particular type IDs were
   marked as conflicting in this phase.  We don't need the FE hashes any more
   after this: we can throw them away, and all the mappings that relate to them.

 * Generate real hash values for all types in the inputs, recursively traversing
   structures and unions' members etc, but still stopping at real forwards:
   repopulate ctf_dedup_type_hashed from scratch.  (Check for, and break,
   cycles, but emit a warning if you find one, and treat the cycle as if it
   ended in a forward.  This will produce slightly worse output than otherwise
   but is mostly there to prevent hangs on invalid inputs).  Replace the
   name->FE-hash mapping with a name->real-hash mapping (in
   ctf_dedup_name_hashes again).  Create an extra such mapping that maps from
   all s/u/e names to a list of hashes of the underlying structs/unions/enums
   (*ignoring* forwards): call this the real-struct mapping,
   ctf_dedup_real_structs. Flip through the real-struct mapping after it's built
   and erase all entries that have more than one associated hash: transform the
   list into a simple item for ease of access.

 * The CTF linker has a new 'final link' flag which is flipped on when the CTF
   output is not expected to be fed back into the deduplicator again.  If the
   final link flag is on, populate a mapping *in each input* from hashes of all
   forwards in that dict to their corresponding structures/unions/enums for
   those forwards that have an s/u/e in scope and root-visible in that input
   dict.  Call this the "per-TU forward-unification mapping",
   ctf_dedup_forward_unification.  This is the only state stored in the input
   dicts.

 * Recompute all real hash values, peeking through the ctf_dedup_real_structs
   mapping to find the hashes of forwards (thus, replacing the hashes of such
   forwards, where used, with the hashes of the structs they point to, as if
   they were non-forwards).  Refill the output mapping with these hashes instead
   of the FE-hashes it used to contain. Note that it *still contains* forwards:
   but types that *reference* them use the hashes of the pointed-to structs
   instead. Also repopulate the name->real-hash mapping.

 * If the final-link flag is on, now that the hashes are stable, replace the
   real-struct mapping with a forward-elision mapping that maps from hashes of
   forwards to hashes of the struct/union/enum that should replace
   them. (Optimization opportunity: we don't need to recompute all hashes, only
   all hashes potentially affected by the unification above. But it's not clear
   how to exploit this without much more complex dependency tracking.)

 * If the final link flag is not on, go through the ctf_dedup_name_hashes
   name->real-hash mapping for all CTF namespaces: any name with many hashes
   associated with it which *are not the hashes of forwards* is ambiguous.  Mark
   all but the most common hash as conflicting in the output.

 * (There is a place here where the output machinery can choose to change some
   unconflicting types to conflicting: see below.)

 * Recursively traverse the output mapping: mark all types referencing a type
   marked as conflicting as conflicting themselves. No type need be visited more
   than once.  (This recursive traversal method is also used for final emission.)

Actual emission (not itself part of grouping) is now a matter of going through
the output mapping and emitting each type in turn via the same recursive
traversal method: we track the mapping from hash to output type ID to link
things together.  If the final link flag is on, we use the forward-elision
mapping in this recursion, so that forwards that unambiguously reference only
one struct/union/enum are unified with it and the forward is elided.  If the
final-link flag is off, no unification is done (because a unified set of types,
though more convenient for users since they can often ignore forwards, will
contain cycles, which this algorithm cannot handle).

Note one wrinkle here: if you have two struct foo's with different definitions
in the input set, they are *not* considered unifiable (since we removed them
from the real-struct and thus the forward-elision mapping), so users will have
to deal with forwards citing them in other TUs. This is a feature: the other TUs
might be referencing either type, and we cannot tell which it might be.

If a s/u/e does not appear in the forward-elision mapping (and this is a final
link) we can still arrange to unify it with forwards in the same input dict by
looking in the per-TU forward-unification mapping for every forward we emit (as
with the global hash, if there are several and they have distinct hashes, do not
unify).

Because the recursive traverser visits each type only once (by remembering
visited hashes), each type is emitted only once (into a given dictionary).
Precisely how this is done depends on the context in which grouping is being
done: see below.

Unless otherwise specified, types keep the same root-visibility as their input.
(The root-visibility is part of the hash, so a given member of the output
mapping must have a single consistent root-visibility.)

# Algorithm

* If there is a CU mapping in force, determine the mapping from input dict to
  CU-mapped dict (i.e., from file in kernel module to child dict for one
  module).  Iff the mapping reduces the number of dicts, we need a first pass to
  handle that.

  For every CU-mapped (output) dict, open the corresponding input dicts and
  group them into the output.  Emit into the output accordingly, then close the
  input dicts.  Conflicting types are dangerously ambiguous in this case: we
  avoid disaster by marking them all as non-root-visible, so the user cannot
  reference them directly but can chase them from other types.  (We can keep the
  links right easily, because we are working from hashes of types rather than
  names at this stage).  Nothing is emitted into any inputs, so their contents
  don't matter.

  If no CU mapping is in force, this step can be entirely skipped without
  negative consequences (speeding up ld, which never uses one).

  This pass always passes in FALSE for the final link flag.

* Now we consider the CU-mapped dicts generated above to be the inputs.  Group
  them all into a single output.  If the link mode is CTF_LINK_SHARE_DUPLICATED,
  we hook into the place mentioned above where we can transform some
  unconflicting types to conflicting, and look through the unconflicting types,
  changing any unconflicting types whose output mapping references only one
  input dict into a conflicting type.  Following this, for all link modes,
  conflicting types go into the per-CU dict, and unconflicting types go into the
  shared dict.  There is no possibility of conflicts at this stage.

  We walk through the output mapping once in the output dict, then once again
  for each potential conflicting dict (-> CU-mapped input). A type goes into
  (the new dict corresponding to) a given CU-mapped input iff it is marked as
  conflicting and the corresponding dict appears in at least one entry in the
  ctf_dedup_output_mapping for this type's hash.

  This stage passes in TRUE for the final link flag if this is a final link
  (e.g. ld without -r: ctfarchive always says TRUE).
