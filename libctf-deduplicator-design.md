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
IDs are converted into *indexes* by calling CTF_*_TYPE_TO_INDEX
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

# Hashing and cycle detection

The deduplicator relies on recursively hashing types to detect duplication --
but this is quite a difficult job in many real codebases, since the hashing is
necessarily done on a per-input-TU basis before we know which types those TUs
have in common. For instance,

TU a.c:
```
struct B;
struct A
  {
    struct B foo;
  };
```
TU b.c:
```
struct C;
struct B
  {
    struct C bar;
  };
struct A
  {
    struct B foo;
  };
```
TU c.c:
```
struct C
  {
      int womble;
  };
```

In the above, all three structures should be deduplicated, and the forwards
eliminated -- but if we just hash recursively within each TU, each TU's set of
structures will appear completely different and none will be deduplicated. To
resolve this very common case, we have to chase forwards across TUs, while
simultaneously detecting cycles (what if struct C refers to struct A again?) and
also ambiguities (what if two TUs have different structs C? Now they can't be
deduplicated, and maybe it would be better to deduplicate A and B and leave the
forward as a forward).

(This case is *much* more common than it appears: all it takes is for most of
those structures to be in a common header and some of them to refer to
TU-private forwards visible in only one TU, and suddenly the whole struct would
be duplicated if you weren't chasing forwards across TUs.)

To fix this, we have a mixed hashing and cycle-detection algorithm, with some
caching mixed in to avoid having to retraverse things more often than
necessary. This is *not working yet* and needs more debugging.

The algorithm, without cycle-detection, is very simple (though without
cycle-detection it would get stuck in an infinite loop immediately).  There are
gaps in the numbering below where we slot in the cycle-detector later.

 1. Traverse each type in each TU.  Consider the unimplemented type to have the
    all-zero hash and return it immediately.

 3. See if we have seen a type with this ID before: if we have, just return its
    hash from out of cd_type_hashes (but see below for complexities around
    "replaced types" and chased forwards).

 5. Each such type gets a hash value determined by combining the hash values of
    the type's name, kind, isroot flag, and per-kind state: references to other
    types are determined by chasing to and hashing the other type. Only
    user-visible components of a type are part of the hash value: things like
    the type's vlen do not contribute to the hash valu (but the things stored in
    the vlen's variable-length data will usually appear and will contribute).
    It's as you'd expect: structures and unions get each member hashed in turn,
    and the members' names; enums get all their names and enumeration values
    hashed; arrays get the size and index type etc hashed; functions get the
    types of all the args and return type hashed, etc.  Pointers to types hash
    in the *hash of the type pointed to*, not just a name, which means that even
    with nothing beyond this, self-referential structs constitute a cycle.
    Forwards hash in nothing beyond their name and kind (but see below).  We
    remember the final computed hash value (as a string) in the ctf_dedup_atoms
    dictionary, so we can just compare hash values by pointer equality
    elsewhere, and so that we can store copies of hash values everywhere without
    paying the memory cost for more than a pointer.

 11. If this type is a forward, and the forward has a definition in scope in this
     TU, do *not* return the hash value we just computed: rather, throw it away,
     and hash the definition the forward is forwarding to instead.

 12. If not, and we know which structures and unions have unambiguous definitions
     across all input TUs (something computed by a prior round of hashing), and
     this forward relates to a single unambiguous definition in some other TU (or
     set of TUs), hash that unambiguous definition instead. This is the only
     place that switches TUs as part of the recursive walk: we will switch back
     as we unwind (and as such it is a possible bug locus, though I think this
     algorithm works, because the hash of identical structures within two TUs
     will, if they cross TUs to a third, always traverse to the same structure
     and compute the same hash from that third structure, since it is by
     definition unambiguous.)

 13. Because types may refer to the ctf_id_t of a forward or its definition
     interchangeably, we record the mapping between these forwards' type IDs and
     their definitions' type IDs in cd_replaced_types.  All lookups in
     cd_type_hashes, including the lookup above but also the lookups at emission
     time, check cd_replaced_types first.  If this is a replaced type, return
     the hash just computed here.

 15. Remember the type in cd_type_hashes, and call the population function our
     caller requested. (If you like, you can model this as hashing everything
     and then calling the population function on every type in turn, but getting
     the ordering of population-function calls right if you actually do it that
     way would be painful.)

This would work if the type graph had no cycles, no self-referential structs,
etc: but the graph obviously does contain cycles if you consider
self-referential structs, and contains many more if you chase forwards to their
referents as aggressively as we do.  So we must detect cycles as we go.  Given
that a cycle can be entered in different places, e.g. in

```
struct B;
struct A { struct B foo; };
struct B { struct A bar; };
```

other types could refer to either struct A or B, the hashing algorithm above may
enter a cycle at any point in that cycle: but we want to consider one cycle
entered in two different places to be the same cycle, hashed identically.

We solve that by extending the algorithm above with a simple breadcrumb-based
cycle detector.  The cycle-detector works by remembering (as we recurse down)
which types we are working on, then, if we spot a type we are already working on
in the recursive traversal, we know both that we are in a cycle and where the
top of that cycle is.  On unwinding, we merge this knowledge across recursive
branches, then when we hit the top of the cycle, rehash it starting from a fixed
point determined by comparing the names of suitable types on the way up.

The hashing function receives the state for the cycle detector at the type above
this one ("cycle_detection_above"), and the state for this one type
("cycle_detection"): it itself initializes new state ("cycle_detection_below")
for the next level of recursion down.  It is each level of recursion's
responsibility to merge "cycle_detection" into "cycle_detection_above", then
blank out "cycle_detection" so that it does not contaminate its sibling
types. (This could have been implemented by having every hashing call do the
blanking out for the "cycle_detection_below" right after the call, but this
would have been much more bug-prone due to the sheer number of distinct
recursive call sites.)

The merging of cycle-detector state is done by ctf_dedup_propagate_upwards: all
non-error return loci from ctf_dedup_rhash_type that might possibly be in a
cycle must call ctf_dedup_propagate_upwards first, as long as they might
participate in cycles that haven't yet been rehashed.  (The only places that
last bit applies to are the return point for the unknown/unimplemented type, the
return point for top-of-cycles rehashing, and the return loci for types in the
cd_type_hashes cache, all of which must already have been rehashed if they need
it and cannot be contained within larger cycles without them having been
identified and rehashed as well. This is a possible bug locus: I'd be happy if
someone else could verify this reasoning.)

(This is all made more complicated by the desire to not rehash types more than
once unless we absolutely have to, but that's the gist of it.)

 1. Traverse each type in each TU.  Consider the unimplemented type to have the
    all-zero hash and return it immediately.

 2. If we are not currently in a recursive rehashing, look in the temporary
    per-cycle hash cache to see if we have seen a type with this ID before: if
    we have, restore the cycle-detector state we preserved at the time (so we
    know where e.g. the top of the cycle would be if we had traversed all these
    types) and return the hash of that type from out of the temporary per-cycle
    hash cache (but see below for complexities around "replaced types" and
    chased forwards: note, the existing code doesn't take this into account
    because I just spotted this while writing these docs).  (This cache is
    emptied whenever we hit the top of a cycle: see step 9 below.)

 3. See if we have seen a type with this ID before: if we have, just return its
    hash from out of cd_type_hashes (but see below for complexities around
    "replaced types" and chased forwards).

 4. Initialize the local cycle-detection state for this type and points below,
    and check to see if this type is the bottom of a cycle (see
    ctf_dedup_type_bottom_of_cycle) by checking to see if we are already working
    on this type.  If the recursion depth D of the type when we worked on it
    last is closer-to-zero than the depth previously known to be the top of this
    cycle, this type is the top of its cycle: adjust the top-of-cycle depth to
    match D.  If the type is the bottom of a cycle, pretend that it is of kind
    CTF_K_UNKNOWN (simply to avoid hashing in any more state into it and to
    suppress further downward recursion and break the cycle): otherwise,
    remember that we are working on this type now.

    If this type is in a cycle, and is a forwardable kind (struct, union, enum)
    with a name (i.e. a tagged struct/union/enum), it is a candidate for a fixed
    point to start the rehashing from.  Record that name, and the corresponding
    type ID.  (XXX done elsewhere right now).  (We consider only tagged
    structs/unions/enums as potential fixed points because *all* cycles must
    contain at least one of these, so if we look at these we have no risk of
    ending up with a cycle with no fixed point to rehash from: and if one of
    these is guaranteed to exist, there's no point looking at any other names,
    so we can save a tiny bit of time.)

 5. Each such type gets a hash value determined by combining the hash values of
    the type's name, kind, isroot flag, and per-kind state: references to other
    types are determined by chasing to and hashing the other type. Only
    user-visible components of a type are part of the hash value: things like
    the type's vlen do not contribute to the hash valu (but the things stored in
    the vlen's variable-length data will usually appear and will contribute).
    It's as you'd expect: structures and unions get each member hashed in turn,
    and the members' names; enums get all their names and enumeration values
    hashed; arrays get the size and index type etc hashed; functions get the
    types of all the args and return type hashed, etc.  Pointers to types hash
    in the *hash of the type pointed to*, not just a name, which means that even
    with nothing beyond this, self-referential structs constitute a cycle.
    Forwards hash in nothing beyond their name and kind (but see below).  We
    remember the final computed hash value (as a string) in the ctf_dedup_atoms
    dictionary, so we can just compare hash values by pointer equality
    elsewhere, and so that we can store copies of hash values everywhere without
    paying the memory cost for more than a pointer.

 6. The cycle detector affects this in one way: all downward recursions get
    passed the downwards cycle-detector state, cycle_detection_below, as their
    cycle_detection parameter, and their this-node state, cycle_detection, as
    their cycle_detection_above parameter. i.e. they change like this for a call
    from recursion depth N to depth N+1:

    cycle_detection_above N+1 = cycle_detection N
    cycle_detection N+1 = cycle_detection_below N
    cycle_detection_below N+1 = new, on the stack

    cycle_detection_below is initialized once, passed down to children, and
    otherwise ignored: the children take care of annulling it at their exit
    points (this should probably changed so that children annul it on *entry*
    and the parent does nothing but store it).

    cycle_detection_above is propagated into from cycle_detection right before
    children which might be participating in cycles return.

    cycle_detection (the same thing as cycle_detection_above in children)
    is populated by ctf_dedup_bottom_of_cycle and then receives the propagated
    state from cycle_detection_below in its children.

    We'll cover the merging process below.

 7. If the type is the bottom of a cycle, we return its hash here and do nothing
    more.  (This should probably be moved above the whole rehashing loop: then
    we could avoid the whole faking bottom-of-cycle types as CTF_K_UNKNOWN
    thing.)

 8. Note that we are no longer working on that type (so that further
    bottom-of-cycle checks by child nodes, if there were any, would conclude
    that this type was not in a cycle).

 9. We are at the top of a cycle iff we are in a cycle and our recursion depth
    is equal to the top-of-cycle depth. We cannot also be at the bottom of a
    cycle in this case: the shortest possible cycle depth, for a directly
    self-referential structure, is two.

 10. If we are at the top of a cycle (the recursion depth is equal to the
     cycle-detection state's top-of-cycle value), initiate a rehashing from a
     stable point.  Empty the temporary per-cycle hash cache: all the values in
     it are about to be recomputed.  Then initiate a recursive rehashing from the
     cdcd_fixed_point_id, a fixed point for all traversals into this cycle, with
     the CTF_DEDUP_HASH_INTERNAL_CYCLE flag to note that this is a rehashing
     (this flag is never turned off by downward traversals). Make sure that in
     the course of this rehashing the cycle detector didn't find *another* cycle
     terminating *above* this point (how could it?  excepting a bug, of course),
     then fetch the hash of *this* type from cd_type_hashes (which was probably
     rehashed way down in the middle of the fixed-point cyclic rehashing), bump
     the count of cycles, blank out the cycle_detection state at our level (but
     allocated by our parent) to avoid contaminating our sibling types, and
     return.

 11. If this type is a forward, and the forward has a definition in scope in this
     TU, do *not* return the hash value we just computed: rather, throw it away,
     and hash the definition the forward is forwarding to instead.

 12. If not, and we know which structures and unions have unambiguous definitions
     across all input TUs (something computed by a prior round of hashing), and
     this forward relates to a single unambiguous definition in some other TU (or
     set of TUs), hash that unambiguous definition instead. This is the only
     place that switches TUs as part of the recursive walk: we will switch back
     as we unwind (and as such it is a possible bug locus, though I think this
     algorithm works, because the hash of identical structures within two TUs
     will, if they cross TUs to a third, always traverse to the same structure
     and compute the same hash from that third structure, since it is by
     definition unambiguous.)

 13. Because types may refer to the ctf_id_t of a forward or its definition
     interchangeably, we record the mapping between these forwards' type IDs and
     their definitions' type IDs in cd_replaced_types.  All lookups in
     cd_type_hashes, including the lookup above but also the lookups at emission
     time, check cd_replaced_types first.  If this is a replaced type, return
     the hash just computed here.

 14. Remember the type: if this is a cycle, but *not* a cyclic rehashing, the
     hash value we have computed will be invalidated soon, so remember it in the
     temporary per-cycle hash cache, along with the entire cycle-detector state:
     anyon wanting this value will want to know what the top of the cycle was
     known to be at the time, what the fixed point was, etc. Otherwise, this is
     a permanent and unchanging hash value: remember it in cd_type_hashes.

 15. Call the population function our caller requested. (If you like, you can
     model this as hashing everything and then calling the population function
     on every type in turn, but getting the ordering of population-function
     calls right if you actually do it that way would be painful.)

 16. (and at every other return point): propagate cycle-detector state upwards
     via ctf_dedup_propagate_upwards (see above).  Propagation of state for a
     type in a cycle consists of several independent stages:

     - if this type is in a cycle, the parent type is also in a cycle.
       (Propagation is not done when we are the top of a cycle.)

     - propagate the fixed-point name and the matching ID of the type with that
       name upwards if either there is no name in the cycle-detector state above
       or the name strcmp()-sorts later than the name  below. (strcmp() is
       arbitrary: the comparator can be anything as long as it is stable.)

     - propagate the top-of-cycle depth upwards iff it is lower (I.e. closer to
       the top of the call stack) than the depth in the state above. This means
       the cycle known about above has been subsumed by a larger one, which if
       rehashed will also rehash the smaller sub-cycle.

     - blank out the cycle-detector state below, which will be reused for any
       siblings of this type and must not contaminate them.

I *think* this works. The effect should be to propagate is-in-a-cycle
information up the call graph, pushing tops-of-cycles upwards as needed and
finding earlier and earlier-sorting fixed points as we go: then, when we
eventually unwind to the top-of-cycle we spotted, we have a consistent fixed
point no matter which TU or type this cycle was entered from, and once we rehash
we have a consistent hash no matter which TU we might be in, if this really is
the same cycle. (Is it working? No, so the reasoning is clearly flawed, but it
*seems* like it should work once the bugs are knocked out of it.)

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
   their referent is hashed instead. We remember this hash in cd_type_hashes in
   the output (at this stage, as a pure optimization to speed up hashing of
   other things that cite the same type: it is not otherwise used).  We detect cycles 

   See "Hashing and cycle detection" above for more info on the hashing scheme.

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
