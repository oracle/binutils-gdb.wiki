# CTF spec

<http://www.esperi.org.uk/~oranix/ctf/ctf-spec.pdf>

# IDs and parents

Types in CTF are stored in dictionaries. CTF types are identified by IDs
(ctf_id_t), which are unique within a dictionary but not outside
it. Dictionaries can be in a one-level parent/child relationship, where the
parent contributes types that can be used by types in the child (and indeed in
many children).

The parent is associated with the child after ctf_open(), via ctf_import():
while in theory this relationship is dynamic because nothing stops you picking a
different dictionary as parent every time you ctf_import, in practice it is
fixed because types in the child will refer to types in the parent, and nothing
will work well if those types change! The cth_parname in the CTF dictionary
header identifies the parent associated with a given dictionary (if any), but
it's up to the client calling ctf_open() to decide how to interpret this, where
to get the parent from etc. Usually a single shared parent contributes types to
many children.

Output from GNU ld (and the ctf_link API) typically arranges to have parents and
children in a single ctf_archive_t in the .ctf section (if there are no
children, a raw ctf_file_t is used instead): the shared parent is in the archive
member named ".ctf", while the children are associated with single input
translation units and are stored in members named after the translation units
from which they are derived.

The ctf_id_t which identifies types appears in CTF dictionaries' types sections
when types refer to other types: e.g. when a pointer wants to declare the type
it points to.  Usually this is done via the ctf_type_t.ctt_type member.  Type
IDss are converted into *indexes* by calling CTF_*_TYPE_TO_INDEX
(CTF-version-specific: libctf abstracts over this).  In all existing file
formats, you turn a type ID found in a child dictionary into an index by masking
off the high bit: i.e. parent IDs start at 0, child IDs start at 0x80000000,
partitioning the space into two equal halves.

This means that parent dictionaries need not know they are parents when they are
constructed: you can associate a child with a parent long after the parent is
built, if you want to. (But all known CTF deduplicators build both the parent
and at least some children in one go).  The indexes are array indexes into the
type section: each entry is variable-length and a mapping from index to offset
is constructed at ctf_open() time (via ctf_file_t.ctf_txlate).

What are child dictionaries used for? Most links (including all done by GNU ld)
are in link mode CTF_LINK_SHARE_UNCONFLICTED. This mode shares all types it
possibly can: even if a type appears in only one translatoin unit, it is shared
if nothing stops it from being shared, on the grounds that this is most useful
to debugger users. Types are shared by being moved into the parent dictionary:
any lookup from the scope of the parent or any child will find it there.

But not all types are shareable like that. Imagine this case:

a.c:
  int wombat;
  struct foo
  {
    int bar;
  }
  struct quux
  {
    struct foo *bar;
  };
  struct bar;

b.c:
  long wombat;
  struct foo
  {
    int baz;
  };
  struct quux
  {
    struct foo *bar;
  };
  struct bar
  {
    int baz;
  };

In the case above, 'struct bar' is shareable, because there is only one
unambiguous definition of 'struct bar' (if there were other identical
definitions, they would be considered "the same" as well): a definition is
unambiguous if it is a named type that is identical across TUs and all types it
directly or indirectly relates to are also identical (right now we determine
this via SHA-1 hashing).

But 'struct foo' is not shareable, because the two structs foo have members with
different names: and neither is the variable 'wombat', because it's int in one
container and long in the other. You cannot add both of these to one dictionary,
so wombat and foo are considered *conflicting*, and will not usually be placed
in a shared parent dict.  This is done in step 2 below (which identifies 'struct
bar' as unconflicting for the purpose of chasing forwards across translation
units) and step 6 (which identifies struct foo and wombat as conflicting).

Further, because parents are associated with many children, types in the parent
dictionary cannot cite types in any child: from our perspective, this means that
unconflicting types cannot cite conflicting types.  So in the example above we
must consider 'struct quux' conflicting because it refers to the conflicting
type 'struct foo'.  This is done in step 8 below.

The deduplicator makes extensive use of hash values stored in an atoms table
(derived from the hash of a type and all types it recursively references) to
tell whether types are identical, and global type IDs (a squashing of an offset
in an array of inputs and a ctf_id_t) to compactly look up types in CTF input
dicts.  Global type IDs are 64 bits (32 bits for a ctf_id_t and a bunch more
bits for an offset into an array of input dictionaries).  So we can encode them
in a pointer on 64-bit systems: on 32-bit, we stuff them in a hash table and
pass around a pointer to the hash value.  As elsewhere in CTF, we have an
extended form of name called a "decorated name" which puts "s ", "u " or "e " on
the front of names, to distinguish names in different C namespaces without
having to carry around more than a simple string.

# Very simple overview

The deduplication process looks like this. (For now we ignore when precisely CTF
dictionaries are opened and closed: this will change to save memory but won't
change the algorithm.)

1) First, find structures/unions whose definitions are unambiguous across all
   input TUs, by recursive hashing. Hash every type in every input dictionary and
   store them in cd_type_hashes.

   ctf_dedup_hash_type / ctf_dedup_rhash_type / ctf_dedup_populate_all_structs):
   Work over each input dict in turn and hash all the types into cd_type_hashes
   (input global type IDs -> type hash value).

   This identifies cycles within single TUs, and rehashes them from a fixed point
   (that structure/union tag within the cycle with the alphanumerically earliest
   name), but if a cycle spans TUs, it will not be detected.

2) Remember the names of every tagged struct/union/enum in cd_all_structs.
   ctf_group then works out cd_unconflicting_struct_ids from this (a set of input
   global type IDs).  (See above for an example.)

3) Then rehash everything, using the cd_unconflicting_struct_ids to chase
   forwards to unambiguous structs/unions across TUs, identifying cycles that
   cross TUs and rehashing them from a fixed point as well.

   (ctf_dedup_hash_type / ctf_dedup_rhash_type / ctf_dedup_populate_name_hashes)

4) Hashes all the types into cd_type_hashes (as above), and also remembers a
   mapping from type hash value to a set of input IDs for each type
   (cd_output_mapping)

5) Create a mapping from (namespaced) C identifier to a count of
   distinct types observed with that name (cd_name_counts).

6) ctf_dedup_detect_name_ambiguity: Go through the cd_name_counts and mark
   conflicting things.  For structures/unions/enums (forwardable types not in
   the main C namespace), any case in which we have multiple non-forward hash
   values with that name is considered ambiguous, and all structures are
   considered conflicting: for non-forwardable types we can do a bit better, and
   declare that the most common such type is not conflicting (and can be shared)
   while all the others cannot be.  We can't do that for forwards because we
   don't want to unify a forward to a conflicting type with any structures
   (since many structures with the same name might be the one meant): but if we
   promoted any of those structs into the shared dict, libctf would
   automatically unify it with the forward in the shared dict and oops now the
   user can't tell it's ambiguous any more.

   Conflicts are marked using ctf_dedup_mark_conflicting_hash to shove the
   hashes of the conflicting types into cd_conflicting_types.

Now we have the deduplicated hash values in shape and we can repeatedly walk
over the output mapping and start to do things with it.  This is done via
ctf_dedup_walk_output_mapping / ctf_dedup_rwalk_output_mapping.  This walks the
type graph by assuming all global type IDs corresponding to a given hash value
to be equivalent, picking one, and walking it, recursively reinvoking itself.
We do crude cycle detection.  Callers can avoid traversing structures to avoid
getting into impossibly deep recursion.  We call a callback in postorder: each
callback can return an integer, all of which are summed and passed to the next
callback up the tree.

7) ctf_dedup_conflictify_unshared: used in CTF_LINK_SHARE_DUPLICATED links only
   (i.e. the kernel link), mark all types that appear in only one dict as
   conflicting.

8) ctf_dedup_mark_conflicted_children: walk the types in the output mapping via
   ctf_dedup_walk_output_mapping and mark types as conflicting if any of the
   types they cite are conflicting.  (The accumulator mentioned above is used
   here to figure out if any cited types are conflicting). Cycles are demoted to
   conflictedness as a whole.

9) ctf_dedup_emit_type: Actually do the emission, creating CTF dicts as
   needed. Unconflicted types get emitted once, into the parent: conflicted types
   get emitted repatedly, once per entry in the output mapping. (These types are
   necessarily actually identical, or they wouldn't have identical hash values --
   but something, probably a child marking via
   ctf_dedup_mark_conflicted_children, has considered them conflicting
   regardless).  We track the global IDs of emitted types in cd_emission_hashes,
   so that we can map from input global IDs to output global IDs when emitting
   types that cite other types, using ctf_dedup_id_to_target().  To keep
   pointless recursion down, we do not emit structure members at this stage, but
   just record that they should be emitted in cd_emission_struct_members.

   This is *the* major crash locus: we assert that any type cited is a type that
   necessarily exists in the emitted output already (because we must have
   traversed to it and emitted it already).  Sometimes this hasn't happened: so
   far it's been because the type was unimplemented or because we were failing to
   emit the type N types for conflicted types, but I suspect we also have bugs in
   which cycles with other cycles nested underneath them are somehow failing to
   record some of those types in the output mapping during hashing, and thus we
   end up with a type citing a type that we have no record of.

   (The other major crash locus is very similar: in CTF_TYPE_WALK in
   ctf_dedup_rwalk_output_mapping, we sometimes find that the type we are trying
   to traverse to was never properly hashed.)

10) ctf_dedup_emit_struct_members: Work over all the struct members and emit them.

11) ctf_dedup_populate_type_mappings: translate beween the source->target mappings
    used by the deduplicator (in cd_emission_hashes in each output) and the
    source->target mappings used by the ctf-link machinery.  Will probably go away
    eventually, because there's no call to have two incompatible representations
    of this sort of stuff in libctf.

Finally, we shuffle all the output CTF dicts into an array (like the inputs) and
return them.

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

 * Compute a first hash of each type in the inputs.  This is computed by
   recursively hashing this type and all types it recursively references:
   forwards that have a suitable referent in scope in this TU are elided and
   their refernt is hashed instead. We remember this hash in cd_type_hashes in
   the output (at this stage, as a pure optimization to speed up hashing of
   other things that cite the same type: it is not otherwise used).  We detect cycles 

   Cyclic data structures present extra complexities here: we want all items in
   a cycle to yield unchanging hash values no matter at what point we enter the
   cycle, because different TUs may enter the same cycle at different
   points. Detection of cyclic data structures, and isolation of the cycles, is
   done by tracking the global type IDs of all structs and unions that we are
   currently recursing under, and removing them from the tracking as we unwind
   the recursion up past them again: if we encounter one we have already seen as
   we work downwards, we know this is a cycle.  To break the cycle, we pretend
   the just-encountered bottom-of-cycle is a forward and avoid stashing away its
   hash value in cd_type_hashes: but this is only enough to prevent infloops,
   not enough to ensure that we are hashing cycles with the same hash values
   every time we encounter them.  To do that, we must determine some unique
   starting point that all hashing operations that traverse this cycle can start
   from, and that must be present at least once in every cycle.  We already have
   a thing we can use for this: the names of structs and unions that participate
   in the cycle. All cycles must have at least one and they must be unique
   within the TU (and thus, unique within every TU that contains this particular
   cycle, even if we cross TUs to unify forwards with their referents, as a
   later hashing stage does: see below).  So we remember the global type ID of
   the bottom-of-cycle struct, and as we unwind we track the global type ID and
   name of the structure with the lowest-ASCII-sorting name that we have found
   in the cycle so far. In the process, we will probably find and recurse
   downwards through more structure members, etc. These do *not* necessarily
   participate in the cycle: the downward recursion does not carry the cyclic
   information with it -- but it might have some when it comes back up, since
   you can easily have a structure that references itself via multiple
   members. So whenever we traverse the members of a struct or union, check to
   see if it is known to be in a cycle and keep around the lowest-sorting name
   and its global type ID, as before.  Intern the hash values of all hashes
   found in this cycle in a *temporary* hash table, not in the main
   cd_type_hashes. (This is a pure optimization: we could discard it at any
   point and nothing would change.)

   We can detect the top of the cycle by checking as we unwind to see if the
   entry we are currently processing was participating in the cycle and whether
   the traversal below this point ever encountered any elements which have a
   lower recursion depth than this element: if not, this must be the top of a
   cycle (though there might be other live cycles further up that this is a
   non-cyclic branch of). Once we unwind to the top of any cycle, we are ready
   to hash the cycle for real. Discard the temporary hashtab we interned the
   cycles in, and restart hashing starting from the global type ID we recorded
   as the lowest-ASCII-sorting name in this cycle. We need do nothing special
   now: the hashing is identical to non-cyclic hashes. However, at this stage we
   do record the members of this cycle in a pair of mappings from/to
   arbitrarily-assigned cycle ID<->type hash value: we use this later on to
   ensure that if any member of a given cycle is marked conflicted, all are.

   Populate, in cd_all_structs, a mapping from the name of each
   struct/union/enum to a mapping from type hash to global type ID: if we have
   already seen a given hash with a given name, don't populate it again.  You
   can use this to tell whether a given name has multiple type definitions
   associated with it, and for a given type definition, where a type with that
   hash is in some input TU. (All types with that hash, in whatever TU, are
   identical, so we'll only ever need to know about one.)

 * Flip through cd_all_structs after it's built and populate a simpler mapping
   from name to global type ID that contains only those entries in
   cd_all_structs that have exactly one hash value associated with them: this is
   the *unconflicting* structs set, cd_unconflicting_struct_ids.  We know that a
   forward to item in this set can be chased unambiguously.

   TODO: In theory we don't need to build up a mapping from name to set of hash
   values at all. We only need to build up a mapping from name to hash, and then
   if we find that a name is already present and maps to a different hash value,
   we can immediately consider it conflicting. However, this is difficult
   because we track conflicting types by hash, and at this stage we don't know
   the final hash values of any type, because we can't do cross-TU unification
   of forwards until we have the cd_unconflicting_struct_ids to peek through.

 * Recompute all real hash values, peeking through the
   cd_unconflicting_struct_ids mapping to find the targets of forwards that do
   not have targets in this TU, dealing with cyclic data structures as above:
   this operation necessarily flips from one TU to another within a given
   hashing operation, but the cycle detector should still work even in this
   case, though the cycles it detects might sweep across several TUs before they
   terminate.  Fill out the "output mapping", cd_output_mapping, which maps from
   hash values to a set of global type IDs in the inputs: this mapping
   corresponds 1:1 with real types in the output, with types marked conflicting
   yielding one type per input type ID in per-TU dicts and types marked
   unconflicting yielding one type covering the whole hash value in the shared
   dict.

   The only forwards present in this mapping are forwards to
   structures/unions/enums with multiple definitions in different TUs, and
   truly opaque forwards with no target in sight at all.

   For each type that has a name, fill out, in cd_name_counts, a mapping from
   the type's hash value to a count of the number of types the value appeared.

 * Go through the cd_name_counts mapping for all CTF namespaces: any name
   corresponding to a forwardable type with many hashes associated with it which
   are not the hashes of forwards is ambiguous.  Mark all the hashes with that
   name except those of the forwards as conflicting in the output (which may
   still exist, as ambiguous names will have been removed from the unconflicting
   structs set above and thus not peeked through and elided).  Non-forwardable
   types can get a bit of special treatment: we find the most common type with
   each name and mark it unconflicting, then mark all the others as conflicting.
   (We can't do this for forwardable types, because if we inserted the most
   common structure in the parent dict, it would automatically merge with the
   forward, but we want to retain the forwards in this case to emphasise that
   this structure has multiple conflicting definitions and any of them could be
   wanted.)

   The mark-conflicting code used here (and below) automatically handles cycles,
   by looking in the cd_cycles mapping populated above and marking every member
   of a cycle as conflicting if any member is conflicting.  (Conflicting types
   must only be referenced by other conflicting types.)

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
traversal method: we track the mapping from hash to output ctf_id_t to link
things together: if a type (== hash value) is marked conflicting, we recursively
emit every ctf_id_t corresponding to that type in turn, otherwise we pick one at
random (since they should all be equivalent) and emit only it.  Because the
recursive traverser visits each type only once (by remembering visited hashes),
each type is emitted only once (into a given dictionary).  Precisely how this is
done depends on the context in which grouping is being done: see below.

# Algorithm

* If there is a CU mapping in force, determine the mapping from input dict to
  CU-mapped dict (i.e., from file in kernel module to child dict for one
  module).  Iff the mapping reduces the number of dicts, we need a first pass to
  handle that (and since CU mappings almost always reduce the number of dicts,
  for now we simply assume that).

  For every CU-mapped (output) dict, open the corresponding input dicts and
  group them into the output.  Emit into the output accordingly, then close the
  input dicts.  Conflicting types are dangerously ambiguous in this case, since
  there is only one output and no per-CU outputs: we avoid disaster by marking
  them all as non-root-visible, so the user cannot reference them directly but
  can chase them from other types.  (We can keep the links right easily, because
  we are working from hashes of types rather than names at this stage).  Nothing
  is emitted into any inputs, so their contents don't matter.

  If no CU mapping is in force, this step can be entirely skipped without
  negative consequences (speeding up ld, which never uses one).

* Now we consider the CU-mapped dicts generated above to be the inputs.  Group
  them all into a single output.  If the link mode is CTF_LINK_SHARE_DUPLICATED,
  we hook into the place mentioned above where we can transform some
  unconflicting types to conflicting, and look through the unconflicting types,
  changing any unconflicting types whose output mapping references only one
  input dict (XXX not implemented yet: and, if it is in a cycle, no member of
  the cycle references more than one input dict) into a conflicting type (except
  that if such a type is referenced by a forward, and neither the type nor
  forward are otherwise conflicting, this type is not conflicting either: the
  converse case, of a forward that appears in only one TU but that references a
  struct/enum/union that is referenced in many, could be covered as well but
  seems not worth the CPU time).  Conflicting types then go into the appropriate
  per-CU dict (creating it if need be), and unconflicting types go into the
  shared dict.  There is no possibility of conflicts at this stage.

  We walk through the output mapping once in the output dict, then once again
  for each potential conflicting dict (-> CU-mapped input). A type goes into
  (the new dict corresponding to) a given CU-mapped input iff it is marked as
  conflicting and the corresponding dict appears in at least one entry in the
  cd_output_mapping for this type's hash.
