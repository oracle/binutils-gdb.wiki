# CTF spec

<http://www.esperi.org.uk/~oranix/ctf/ctf-spec.pdf>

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
   an actual struct/union/enum. We remember this hash in cd_type_hashes in the
   output (at this stage, as a pure optimization to speed up hashing of other
   things that cite the same type: it is not otherwise used). and in a simple
   mapping of FE-hash -> set of (input dict, type ID) in the output (the input
   dicts and type IDs are packed together for storage in a single hash
   key/value, and all the hashes are stored in an atoms table, but that is
   merely an implementation detail).  We will refill this later with real
   hashes, at which point it will correspond 1:1 with real types in the output:
   so we'll call it the "output mapping", cd_output_mapping.

   For all root-visible types with names, remember the mapping from name of type
   in the appropriate CTF namespace (struct, union, enum, other) -> list of
   FE-hash value, in cd_name_hashes.

 * Go through cd_name_hashes for all CTF namespaces in turn.  Any name with many
   FE hashes associated with it is necessarily ambiguous: mark all of them as
   conflicting.  We don't need the FE hashes any more after this: we can throw
   them away, and all the mappings that relate to them.  (We identify
   conflicting types by type ID initially, until the last stage of hashing is
   complete and the hashes stabilize: then we transfer all the conflict markers
   into hash form so that we can look them up without doing O(n) traversals.)

 * Generate real hash values for all types in the inputs, recursively traversing
   structures and unions' members etc, but still stopping at real forwards:
   repopulate cd_type_hashes from scratch.  Check for, and break, cycles,
   treating the cycle as if it ended in a forward.  This unambiguously detects
   self-referential structs.

   Replace the name->FE-hash mapping with a name->real-hash mapping (in
   cd_name_hashes again).  Create an extra such mapping that maps from all s/u/e
   names to a set of hashes of the underlying structs/unions/enums (*ignoring*
   forwards): call this the real-struct mapping, cd_real_structs. Flip through
   the real-struct mapping after it's built and erase all entries that have more
   than one associated hash (these entries are ambiguous and hence conflicting):
   transform the list into a simple item for ease of access.

   TODO
   However... this does point out a simplification I hadn't thought of: we
   don't need to build up a mapping from name to set of hashes at all. We
   only need to build up a mapping from name to hash, and then if we find
   that a name is already present and maps to a different hash, we can
   immediately consider it conflicting. (We'd have to replace it with...
   *something*, rather than just erasing it, or the next usage to come
   along would be considered unconflicting, but a sentinel value like NULL
   or (void *) 1 or something would work just fine.)
   TODO

   Cyclic data structures present extra complexities here: we want all items in
   a cycle to yield unchanging hash values no matter at what point we enter the
   cycle, because different TUs may enter the same cycle at different
   points. Detection of cyclic data structures, and isolation of the cycles, is
   done by tracking the type IDs of all structs and unions that we are currently
   recursing under, and removing them from the tracking as we unwind the
   recursion up past them again: if we encounter one again as we work downwards,
   we know this is a cycle.  To break the cycle, we convert the just-encountered
   cyclic endpoint into a fake forward and avoid stashing away its hash value:
   but this is only enough to prevent infloops, not enough to ensure that we are
   hashing cycles with the same hash values every time we encounter them.  To do
   that, we must determine some unique starting point that all hashing
   operations that traverse this cycle can start from.  We already have one: the
   names of structs and unions that participate in the cycle. All cycles must
   have at least one and they must be unique within the TU (and thus, unique
   within every TU that contains this particular cycle).  So we remember the
   type ID of the cyclic-endpoint struct, and as we unwind we track the type ID
   and name of the structure with the lowest-ASCII-sorting name that we have
   found in the cycle so far. In the process, we will probably find and recurse
   downwards through more structure members, etc. These do *not* necessarily
   participate in the cycle: the downward recursion does not carry the cyclic
   information with it -- but it might have some when it comes back up, since
   you can easily have a structure that references itself via multiple
   members. So whenever we traverse the members of a struct or union, check to
   see if it is known to be in a cycle and keep around the lowest-sorting name
   and its type ID, as before.  Intern the hash values of all hashes found in
   this cycle in a *temporary* hash table, not in the main cd_type_hashes.

   Once we unwind to the top of the cycle (the type ID of all structs and unions
   still in the cycle is empty), we are ready to hash the cycle for
   real. Discard the temporary hashtab we interned the cycles in, and restart
   hashing starting from the type ID we recorded as the lowest-ASCII-sorting
   name in this cycle. We need do nothing special now: the hashing is identical
   to non-cyclic hashes.

 * Recompute all real hash values, peeking through the cd_real_structs mapping
   to find the hashes of forwards (thus, replacing the hashes of such forwards,
   where used, with the hashes of the structs they point to, as if they were
   non-forwards), dealing with cyclic data structures as above.  Refill the
   output mapping with these hashes instead of the FE-hashes it used to
   contain. Note that it *still contains* forwards: but types that *reference*
   them use the hashes of the pointed-to structs instead. Also repopulate the
   name->real-hash mapping.

 * The CTF linker has a new 'final link' flag which is flipped on when the CTF
   output is not expected to be fed back into the deduplicator again, in which
   case cycles are permitted.

   Go through the cd_name_hashes name->real-hash mapping for all CTF namespaces:
   any name with many hashes associated with it which are not the hashes of
   forwards is ambiguous.  Mark all the hashes except those of the forwards as
   conflicting in the output, and note the hashes of the forwards in a new
   cd_forwards_to_conflicting hash.  Any name with at least one forward and
   exactly one non-forward associated with it is a forward to a concrete type:
   note the mapping from forward to type in cd_forward_unification.  (During
   final links, we emit these as root-visible: otherwise, we always emit them as
   non-root-visible, to prevent unification with their unambiguous target from
   causing cycles before we are ready for them.)

   As with the hashing code, the emission code needs a bit of special-casing
   to detect cycles and emit the members of structures/unions only once we
   have emitted all their constituent types, even if one of those types is
   the structure/union type itself.)

 * (There is a place here where the output machinery can choose to change some
   unconflicting types to conflicting: see below.)

 * Recursively traverse the output mapping and mark all types referencing a type
   marked as conflicting as conflicting themselves: there is no need to chase
   the targets of forwards. No type need be visited more than once.  (This
   recursive traversal method is also used for final emission.)

   We visit all children of each type recursively, calling the callback after
   each: nodes already visited are not traversed, but the callback *is* called
   for those nodes (but not their children).  The return value of the callback
   at each level is accumulated and passed to the callback at the next level up:
   this can be used to discern if any already-conflicted or newly-marked-
   conflicted children exist, and mark the current level as conflicted too.

Actual emission (not itself part of grouping) is now a matter of going through
the output mapping and emitting each type in turn via the same recursive
traversal method: we track the mapping from hash to output type ID to link
things together.  All unconflicting forwards that appear in
cd_forwards_to_conflicting are always emitted with their root-visible flag on:
if the final link flag is on, all forwards that appear in cd_forward_unification
are emitted as root-visible, to allow addition of the target to replace the
forward: otherwise, such forwards are always emitted with their root-visible
flag off. Remaining forwards are emitted with their root-visible flag on, since
they have no targets and will be cited as forwards by other types.  Other types
are emitted with the same root-visible flag as their originals (all of which
necessarily have the same root-visibility, since this is hashed into the type
hash).

One downside here: if a forward has multiple conflicting targets, we cannot
unify it with any of those targets.  This is because the forward will likely
appear in cd_forwards_to_conflicting, and thus be root-visible in the shared
type dict: this dict is the parent of the TU-specific dict in which the specific
forwards appear, and we cannot unify types with forwards that are in a different
dict, even if it is a parent, without a significant format change.  (This case
is probably so rare that doing any such thing is pointless. A possible
improvement might be that types rendered hidden because they were ambiguous in a
many-to-one CU mapping -- i.e. types in kernel modules that contain multiple
distinctly-defined structure definitions -- could be unified with their forwards
and turned straight into cyclic definitions, but this is *extremely* rare and
not worth optimizing for, at least not yet.)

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
  handle that (and since CU mappings almost always reduce the number of dicts,
  for now we simply assume that).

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
  input dict into a conflicting type (except that if such a type is referenced
  by a forward, and neither the type nor forward are otherwise conflicting, this
  type is not conflicting either: the converse case, of a forward that appears
  in only one TU but that references a struct/enum/union that is referenced in
  many, could be covered as well but seems not worth the CPU time).  Following
  this, for all link modes, conflicting types go into the per-CU dict, and
  unconflicting types go into the shared dict.  There is no possibility of
  conflicts at this stage.

  We walk through the output mapping once in the output dict, then once again
  for each potential conflicting dict (-> CU-mapped input). A type goes into
  (the new dict corresponding to) a given CU-mapped input iff it is marked as
  conflicting and the corresponding dict appears in at least one entry in the
  cd_output_mapping for this type's hash.

  This stage passes in TRUE for the final link flag if this is a final link
  (e.g. ld without -r: ctfarchive always says TRUE).
