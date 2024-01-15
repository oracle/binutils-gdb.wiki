# Nick Alcock's TODO list for libctf and CTF file format

(Utterly unofficial, off-top-of-head, not a promise etc)

Roughly listed in the order I plan to do them. Generally each is a blocker for
the ones below, but not always (e.g. LZMA-compression is quite easy to add
without doing any of the rest, as is Burrows-Wheelerizing things, and is
probably a good thing for someone else to try).

(Backtrace section not documented at all yet, but it will happen.)

# API improvements not requiring a format bump

## Handling of ambiguous types and things that point to them

Right now if you find a type in the parent dict, unless it's a struct or union
there is *no* indication that it might be ambiguous: the assumption is that if
the caller cares about that she'll be asking from the perspective of the child
dict she cares about the definition in. This means that anyone who cares about
all of them, or is working from the perspective of the root dict, has to hunt
these things down themselves.

This is needlessly annoying and inefficient, and we already have suitable
machinery to make it much better.

The ctf_arc_symbol_* functions, which look up a symbol in an archive and return
whichever the first dict is it appears in, were added because symbols have types
defined in only *one* dict, so you were sure to need a way to hunt them down:
but we should have something similar for all types.

Probably the right way to do this is to implement ctf_arc_{thing}_next()
iterators that return (dict, type) pairs for other things you can look up by
(variables, etc) and then a ctf_arc_{thing}() that just grabs the first item off
the iterator.

Things that spring to mind: ctf_arc_lookup_by_name, ctf_arc_variable_next...
but the most important one is ctf_arc_lookup_ambiguous, which is passed an
*existing type* which may be ambiguous and hands back the *next* one (using
an internally-cached iterator). This means you can resolve ambiguous types
by just repeatedly doing

while ((type = ctf_arc_lookup_ambiguous_next (arc, &dict, &i, &type)) != CTF_ERR) ...

You can have a variant that conceals the iterator (inside the ctf_archive_t) so
you don't need to worry about managing it:

while ((type = ctf_arc_lookup_ambiguous (arc, &dict, &type)) != CTF_ERR) ...

# Format v4 improvements

## Try to revive string chunking

(Significant compactness improvement, as in, uncompressed file sizes 1/3 of what
 they were. Difficulty: low because I already wrote it: this will be an early
 experiment.)

*Shrinks the strtab a lot, the single largest section in the dict.*

Before I do anything else I'm going to try to revive the string chunking work,
which tried to express as many strings as possible as references to a chunk
table of references to strings, divided up at _ and lower-to-uppercase changes.
This was ruined by the comparative incompressibility of the chunk indexes, so
that the *compressed* dicts were often bigger than they were before.  We can try
to bring that back by moving the chunk index section to *after* the string
section and compressing everything *but* the chunk index section (conceptually
dividing dicts into compressed and non-compressed regions, and moving the chunk
index into the non-compressed region).  This might give us better compression
overall: or worse. But it's easy to try, mostly already exists, and might give
big wins, so let's see.

Another possible enhancement rolled in from the strtab chunking code, which
again may hurt compression and never be implemented (will test it, since this
code is already written): once we know the size of the internal and external
string tables (at link time), we can shrink the offsets of all string references
in the CTF format correspondingly. Doing it on a bit-tight basis is ridiculous
but we can certainly arrange to use 24-bit offsets if the strtabs do not exceed
2^23 bytes in size, and 16-bit offsets if the strtabs do not exceed 2^15. This
saves one byte per type, structure member, etc for nearly all CTF dictionaries
(even without the structure member optimizations below), and two bytes per type
for smaller ones.

## Tail-merge the strtab

This is trivially done by sorting twice, first on the reversed strings in the
strtab, then turning all possible strings into tail pointers (easy now they're
all adjacent), then sorting the new smaller set lexicographically as now.
(Not sure if the complexity is worth it after chunking is in force, but it's
worth a try: and if chunking doesn't work out, it's definitely worth it.)

## Properly denote the names of sections used in CTF dicts

(Format flexibility against future changes of a sort which have already happned
in the past. Priority: high. Difficulty: low.)

*Lets dicts whose symbols and strings come from dicts other than .dynsym /
 .dynstr work properly* (right now, we are forced to guess, with horrible
 v3-only flags in the header that mean "no, look over here".)

Right now, we are forced to guess whether the string and symbol table sections
the CTF consumer uses are the same as those used by the producer, via a header
flag in the preamble.  Replace this with header fields giving the section names
(which will probably have to be stored in the CTF strtab simply because they'll
be needed to get hold of the external strtab), so we can be sure of always
agreeing between producer and consumer.

## Compression improvements

(Major compactness improvements. Priority: high. Difficulty: moderate, entirely
because of compatibility concerns on weird platforms.)

*Obviously likely to have major dict size wins.*

Introduce LZMA compression and zstd compression (easy, but what happens if the
consumers do not have a libctf linked against the compressor of discourse?
dlopen it! fail if we don't have it at all. What happens with .gnu_debugdata,
which is defined to be LZMA-compressed?)

Making zstd the standard compressor seems likely to be a major win (not in
binutils, but *very* common by now, so if we dlopen it if necessary we can
almost always rely on its being around: a linker option to turn on zlib or lzma
instead seems likely to be good enough).

Try Burrows-Wheeler compression of everything (or of just the strtab) before
compression. Given that Burrows-Wheeler helps almost any compressor (bzip2 was
nothing but Burrows-Wheeler and RLE) it might help a lot (but the time cost
might be too high).

Introduce a "trial serialization" phase, where we make trial decisions, try
compressing, then adjust them and see if the compression improves.  Relatively
expensive, but might have considerable gains someitmes.  (Current decisions we
might adjust: the index / pad tradeoff for indexed symtab sections.)

## Make the variable section redundant

(Reduction in format complexity. Priority: moderate. Difficulty: moderate.)

*This is strictly unnecessary now that we have the data object section. Unifying
 this with the function info section as well (see below) means we gain the
 ability to reference static variables and static functions from e.g. the
 backtrace section without having to duplicate the work to do so.*

It can be made redundant to the data object section given one format change, a
new header field that gives an index to add to all indexes in the object index
section.  You can then have a single data object section that contains both
indexes less than the boundary (in the symtab), and indexes above the boundary
(covered by the object index). Sort the object index section into ascending
order by name and migrate variable section entries into it, and you have
supplanted the variable section. Do the same with the function info and its
index and you have the same feature for functions.

## Unify data object and function info sections

(Reduction in format complexity. Priority: low. Difficulty: moderate.)

*Symbols are symbols, no matter what kind they are. CTF only kept data and
 function symbols in two different sections because it was using two different
 formats for them. This is no longer true, so we can unify the two without
 changing API or losing functionality.*

Not only do these sections have names it is downright impossible to keep
straight, they are redundant: now we store all function prototypes in the type
section as CTF_K_FUNCTION symbols, a function symbol is in all useful respects
just a data symbol with a different type, and storing them in separate sections
just makes everything more complex to no end.

Unify them into one overarching symtab section.

## Record function prototypes somehow

(Expressiveness improvement. Priority: moderate. Difficulty: low.)

*Needed to generate useful headers from CTF. BTF can do it, we should make sure
 our format is expressive enough to do the same thing.*

This probably requires a change to the CTF_K_FUNCTION so that each arg is a
string offset / type pair, not just a type.

## Record GCC attributes somehow

(Expressiveness improvement. Priority and difficulty: probably low.)

*Needed to express everything GCC can produce.*

This one still needs thinking about. Could we treat it as a sort of type kind
and dedup it? That's probably best... probably this is best represented as a
bunch of strings and ints, perhaps with some way to indicate (function parameter
brackets).  Most of the dedup is then done for us by the strtab dedupping :)

## Float format improvements

(Expressiveness improvement. Difficulty: low?)

I don't really know enough about GCC's float formats to know what needs to be
done here, but I do know there are at least some formats GCC can emit that we
can't represent.  We can probably get space to encode them by dropping the
concept CTF invented of "float bitfields", which of course don't exist.

## Ditch the sizehi/sizelo nonsense

(Reduction in format complexity. Difficulty: very low.)

Just use a uint64_t where appropriate.  (We still keep the uint32_t variants
around, for compactness.)

## Array format improvements

(Expressiveness improvement.  Difficulty: low.)

The ctf_array_t is notably faulty, a fault inherited from Solaris:

typedef struct ctf_array
{
  uint32_t cta_contents;	/* Reference to type of array contents.  */
  uint32_t cta_index;		/* Reference to type of array index.  */
  uint32_t cta_nelems;		/* Number of elements.  */
} ctf_array_t;

This is entirely silly.  The element type should, like typedefs and others, be
stored in the ctt_type member of the ctf_type_t: and the element count is the
wrong type!  You can have up to ptrdiff_t elements in an array, so we should
store this either in a uint64_t or a ULEB.  So the ctf_array changes to

typedef struct ctf_array
{
  uint32_t cta_index;		/* Reference to type of array index.  */
  uint64_t cta_nelems;		/* Number of elements.  */
} ctf_array_t;

which is the same size as what we have now, but lets us represent more arrays.

## Per-thread variables

We should handle __thread variables in the symbol table somehow. (Global
__thread variables are rare, but do exist.)

## API change: make enumerated types slice-like

(Expressiveness improvement. Priority and difficulty: low.)

That is to say, rather than giving them a size themselves, like a sort of base
type, make them into a type that holds a reference to the enumerand type, and
let ctf_type_reference return that type.  (This matches the DWARF GCC emits and
is closer to the actual type system, I think.)

All existing callers should be happy with this, because ctf_type_reference on an
enumerator is currently an error.

## Record the size of pointers

(Expressiveness improvement. Priority and difficulty: low.)

After the size of enumerated types, the size of pointers is the last hardcoded
type-related data in libctf.  We should instead record this in a new header
field, so the compiler can tell libctf when pointer sizes change with no need
for libctf to change at all.

## Type section compactness improvements

(Expressiveness and compactness improvements. Priority: high. Difficulty: quite
low now, most of the hard work is done.)

*Bring back the size benefits of overlapping structures which we mostly lost
 with format v3 because the space needed for a ctf_id_t grew so much. This is
 really a regression fix :)*

Extend CTF_K_FUNCTION to include arg names (BTF has this, it seems useful) and
find some way to indicate that a function is unprototyped (no args, rather than
void args).

Introduce new ctf_ttype_t with new info word, which saves four bytes per suitable type:

<pre>
               ---------------------|
   ctt_tinfo:  | kind | tiny | vlen |
               ---------------------|
               15     11    10      0
typedef struct ctf_ttype
{
  uint32_t ctt_name;            /* Reference to name in string table.  */
  uint16_t ctt_info;            /* Encoded kind, variant length (see below).  */
  union
  {
    uint16_t ctt_size;          /* Size of entire type in bytes.  */
    uint16_t ctt_type;          /* Reference to another type.  */
  };
} ctf_ttype_t;
</pre>

This is like ctf_stype_t except that one bit is taken from vlen in ctt_info to
indicate that this type is encoded in a ttype. Only root-visible types with type
kinds < 16 bits, and ctt_size/ctt_type that fit within 16 bits, can use this
representation.  The savings are significant for most dicts (since most
frequently-referenced types have low values and we can easily sort things at
dedup time to make this even more the case), and dropping alignment requirements
allows further flexibility elsewhere.  But saving most space with this trick
requires a new format for structure/union members.

v4 structures and unions have a single word of variant data at the start, before the structure array:

<pre>
               ---------------------------------
   str_info:   | short | shortstr | strtab_off |
               ---------------------------------
               31      30         29           0
</pre>
The 'short' bit indicates whether all types and offsets used by this structure's
members fit within 2^16, when we can use this revised ctf_member_t instead of a
ctf_lmember_t:
<pre>
typedef struct ctf_member
{
  uint16_t ctm_type;            /* Reference to type of member.  */
  uint16_t ctm_offset;          /* Offset of this member in bits.  */
  uint32_t ctm_name;            /* Reference to name in string table.  */
} ctf_member_t;
</pre>
This saves four bytes per suitable member.

If the 'shortstr' bit is set, all structure member name strings lie within a
2^16 offset of the strtab_off value, allowing us to use this even smaller member
structure for all members:
<pre>
typedef struct ctf_smember
{
  uint16_t ctm_type;            /* Reference to type of member.  */
  uint16_t ctm_offset;          /* Offset of this member in bits.  */
  uint16_t ctm_name;            /* Reference to name in string table.  */
} ctf_smember_t;
</pre>
(This structure is not naturally aligned, but we now have code changes in place
to allow for non-aligned type arrays, so that's fine. We need it for ctf_ttype_t
above regardless.)

The format above will usually only be possible when all structure members appear
within the internal string table, but this is the common case anyway. Because
the strtab is sorted, this will usually also only work if conventional C
structure names with constant prefixes within a structure are present.

(A non-format-changing future enhancement to the strtab writer may attempt to
keep strings that encode a single structure's members together to increase the
chance that this optimization is possible, but it is possible this will hurt
compression more than it gains in compactness. It can be done by grouping
strings in the atoms table into 'generations', incrementing the generation
counter every time a structure is started and more than 2^15 bytes of strings
have been written out in this generation, and emitting strtab entries in N
passes, one generation at a time.)

With all these optimizations simultaneously in force, structure members and
generic type table entries drop to half their present size.

## Line numbers?

(Speculative. Expressiveness improvement.  Not really designed yet.)

We probably want *multiple* file/line/col per type (i.e. a list) to avoid
spurious conflicts for identical types in different source files.  Probably best
done via a one-bit info flag that adds file/line info to the start of the vlen
that is otherwise present: the filenames are straight strtab refs, though they
might not be able to come out of the external string table because the .dynstr
doesn't contain such things.

(Variables, func/data objects etc don't get these: only the underlying types
need them.)

# Format V5 improvements

## Drop CTF archives inside .ctf sections

(Reduction in format complexity, space saving, possible further improvements in
compactness in future: priority: medium. Difficulty: medium-high because of the
need to avoid libctf API breaks.)

*Space saving due to elimination of redundant headers, duplicated strings in
 child dict CTF sections, and duplicated types in child dicts, which in this new
 scheme can copy structure from existing types in other child dicts*

New scheme (still under design) allowing the linker to cease producing CTF
archives inside ELF objects when conflicting types are present: instead, labels
gain the new semantics of imposing namespaces over the types they contain, and
each TU gets a labelled region of type space of its own. With a bit of trickery
we can make this transparent to users (except that they don't need to
ctf_import() the parent container any more, but that's OK, that is compatibly
signalled by not giving the child ctf_file_t's a parent label.)

### Implementation maunderings

We still *retain* CTF archives and parent/child relationships, both because they
might be useful for use cases like the kernel (with huge numbers of
rarely-accessed sections), but in ELF objects by default we use labels as
namespaces.

Data structure revisions for this are quite painful.  Labelled-namespace CTF
dicts appear like transparent ctf_archive_t's (with ctfi_archive set in the
ctf_archive_internal), but we *also* return (and populate ctfi_dicts with)
ctf_dict_namespace's.  A struct ctf_namespace is the new internal name for what
is returned to users as a ctf_dict_t: it contains a struct ctf_dict_ir_t pointer
(ctf_dict_ir_t is what is now called struct ctf_dict), a refcount, and a current
namespace string.  Internally we use this to look up things in the right
namespace in the ctf_dict_ir_t as needed.

The ctf_{structs,unions,enums,name} and ctf_lookups fields in the ctf_dict_ir_t
turn into a ctf_dynhash_t of namespace labels pointing to a struct of the above;
the default namespace is ".ctf", of course.  This means we can add namespaces in
any order we like.  We also have a range table (i.e. a btree, in array form)
letting us map from type ID to namespace label.  We add namespaces via
ctf_label_set() (which is currently declared but not defined), which sets the
label assigned to new additions from now on: existing labels cannot be reused,
which ensures the set of labels still tiles the type ID space.  Labels gain a
*parent label* (and ctf_label_set is augmented accordingly: not an API break
since this function doesn't actually exist yet), so that in time we can have
hierarchies more than two deep :) the label section contents is augmented to a
(label, parent, type) triplet accordingly.

Linking using labels is easy enough -- we link exactly like we do now, then
right after structure member emission we go over all child dicts in ASCIibetical
order by name, set the current label in the parent to the child's cuname,
remember the next type ID to be assigned in the parent at this point (call it
the *base*), and emit their contents into the parent one by one: all types
encountered that reference types in the child namespace are rewritten so that
instead of being 0x80000000+N they are base+N.  Then we drop the child dicts.
Doing this post facto means we don't need to worry about the fact that we don't
know the number of types in any child TU when we start type emission (and thus
we don't know at what type ID later child TUs will start).

We do structure delta assignment (see CTF_K_DELTA below) right after this.

## Some new type kinds

### CTF_K_DELTA

(Compactness improvements. Difficulty: moderate, but figuring out how to
actually deltify things might be harder! Of course, that can happen later:
all that's needed now is the format.)

*Expressing structs in terms of the layout of other structs is an obvious space
 win as soon as you have similar-looking but not identical structs.*

This reference kind refers to an existing type (so far, structs, unions, or
enums seem useful), but instead of a membership list it has a set of
instructions that describes how to mutate that type ID's member list to yield a
new type (they're so simple this hardly counts as a language, even a little one:
it has no state or flow control and is just a list of mutations to apply).  Like
CTF_K_SLICE, it is not visible to the lookup API: only the results of its
application are visible.

To avoid alignment problems we split this into two. so the struct/union vlen
looks like this:

struct ctf_delta_insn
{
  size_t num_insns;
  enum ctf_delta_insn insns[num_insns];
  array of insn data[num_insns];
}

Most plausible instructions are pointless because e.g. string entries are only a
strtab offset (four bytes) so they're not actually that long.  More useful
instructions affect ranges of members all at once:

enum ctf_delta_insn { CTF_DELTA_SIZE, CTF_DELTA_SIZE64, CTF_DELTA_NEW_MEMBER,
                      CTF_DELTA_MOVE_MEMBERS, CTF_DELTA_MOVE_MEMBERS64,
                      CTF_DELTA_DEL_MEMBERS };

The insn data is different for each instruction. If the size of the structure is
changed, a CTF_DELTA_SIZE or CTF_DELTA_SIZE64 instruction says what it changes
to: CTF_DELTA_SIZE(64) is always first in the insn array if it is present at
all. The member-changing stuff uses ctf_member or ctf_lmember as appropriate for
the CTF_DELTA_SIZE(64).

struct ctf_delta_size
{
  uint32_t ctlm_new_size;
};

struct ctf_delta_size64
{
  uint64_t ctlm_new_size;
};

struct ctf_delta_new_member
{
  ctf_(l)member_t member;
};

struct ctf_delta_move_members
{
  uint32_t first_moved;
  uint32_t num_moved;
  int32_t offset_delta;
};

struct ctf_delta_move_members64
{
  uint32_t first_moved;
  uint32_t num_moved;
  int64_t offset_delta;
};

struct ctf_delta_del_members
{
  uint32_t first_del;
  uint32_t num_del;
};

The enum vlen has different instructions and I haven't thought them through
yet. Is add/del-range enough, or do we also want "add this value to all enums"
or something? probably not, that feels like a thing that would hardly ever be
used...

### CTF_K_ALIAS

(Compactness improvements. Difficulty: low. Priority: medium.)

CTF_K_ALIAS is similar to CTF_K_DELTA but much simpler and works with all types,
not just structs and unions: it just lets you say "this type is just like that
one named in my ctt_type, look over there".  In combination with the label
namespace stuff above, this lets children get deduplicated against types in
other children (later on: right now the deduplicator doesn't even try to do
that, but this makes it possible in future).

An algorithm for actually deltafying hasn't been designed yet, though obviously
it has something to do with Hamming distance minimization, like always.

## Later possible string chunking work

(Possible compactness improvements. Priority: low. Probably format v5.)

Another roll-in from the strtab chunking work, but not fully implemented so may
be done much, much later: if we arrange to move the external strtab bit into the
LSB rather than the MSB on little-endian hosts, we can determine whether a
string is in the external strtab by inspecting the first byte of all string
offsets. (The endian-swapping code can flip this easily). We can then track the
sizes of the external and internal strtrabs independently and use different
offset sizes depending on which table this is a reference to! We can also reduce
the average size of most offsets by constructing a mapping from offset to index
at open time (treating the strtabs as arrays) and storing indexes instead: as
this costs time, we indicate it with a flag in the header (or rather two, one
per strtab) and only do it if it will reduce the offset size for this
dictionary.

# Deduplicator improvements

Implement a GC pass so that unreferenced types and all types that depend on them
are erased.

## Deduplicator cycle detection

The dedup machinery can still get stuck in a cycle if the compiler emits
corrupted CTF, e.g. a cycle of reference types (e.g. volatile -> const ->
volatile) pointing to each other, or a cycle that contains only non-tagged
structs/unions (maybe a tag got lost, one null byte in the wrong place could do
it).  Hellman came up with an algorithm we can adjust to spot this case very
cheaply.

We keep a cycle-detection slot in which we remember a single GID. Every time the
recursion depth in the hashing machinery passes 2^n, either when winding or
unwinding, we blank that GID. Whenever we recurse downwards, and we are not
looking at a stub (which, obviously, might be a cycle member legitimately, and
we're going to break it), if the slot is not blank and is the same as the GID we
are looking at now, this is a cycle.  If the slot is blank, fill it out.

That suffices. It can take up to half the current recursion depth to spot a
cycle, but it will always spot it in the end.

## Consider enumerators with conflicting enumerands to be conflicting

Right now we don't consider enumerands at all: but if two enumerators have the
same enumerand with different values, no C translation unit could include both
and references to the enumerand would have unclear value. Clearly this is
conflicting!

## Reduce spurious forward creation

Currently we create forwards in the shared dict whenever anything refers to a
conflicted type for which stubs are creatable at all.  But in share-duplicated
mode, we are sometimes creating these when the "conflicted" type actually has
only one reference and should be in the shared dict.  Investigate why and fix
it.  (Example: the kernel's struct mnt_namespace.)

# Bugs

## ctf_symbol_next returning nonsense as type IDs

The precise circumstances are not yet known: reports are that this happens when
running it over object files, but this is hard to understand because ld does
just that (see ctf-link.c:ctf_link_deduplicating_one_symtypetab) and it works
fine.

Track it down and fix it.

## Rewrite ctf_lookup_by_name

This function is a tangled and underspecified mess, with three nasty bugs so
far, two of which could have turned into buffer overruns. It needs a rewrite to
be actually maintainable.

# Missing features

## Add caching to ctf_archive_iter

ctf_archive_next exploits the new dict caching machinery, but ctf_archive_iter
doesn't.  Fix this (probably by re-expressing ctf_archive_iter in terms of
ctf_archive_next).

## Deduplicate on addition to dynamic dicts

It would be easy to hash types on addition to dynamic dicts using the exact same
code that the deduplicator already uses to hash types during deduplication.  We
can store those and then automatically return existing types if a hash matches,
giving us immediate dedup of things like cvr-qual and pointer chains and a
possible large memory saving for some use cases.

# Lookup improvements

## CTF type lookup and ctf_lookup_by_name

This is the function which contains a halfwitted C decl parser so you can pass
it things like foo * or foo->bar.baz and get back the right ctf_id_t. It has
several deficits. The parser isn't very good, but it's not the real problem:
it's good enough for what it does. The problems lie elsewhere:

 - If there is a data object or variable foo, you'd expect to be able to look up
   'foo' to get its type, or e.g. foo->bar if it's a pointer to a structure
   containing a field 'bar'.  You can't.  DTrace has extra code just to do
   this. This seems wrong, and it's easy to fix.

## enum member lookup

Wei-min reports that this may be broken. Cause unknown as yet. (No further
reports: ignore?)

## enumerand lookup

We want a way to look up enumerands by value, and report them all, in dicts
and across archives.

## ctf_type_encoding must work on any type chain terminating with an integral type

In particular, it must work on slices of typedefs, as long as those typedefs are
ultimately typedefs of ints or enums.

## Allow the underlying size of an enum to be defined

GCC can set this, but we can't: we hardwire it to a size plucked out of the air
(the 'machine model').

## ctf_arc_lookup_by_name

We want this, akin to ctf_arc_lookup_by_symbol, for finding the first instance
of a name in an archive. (We probably also want an iterator to get all of them.)

## Lookup by name should prefer non-bitfields

If there are (non-slice) named basic types with nonzero bit_offset, and
non-bitfield types with the same name, the non-bitfield should always be
returned.

## Lookup of type chains terminating in deduplicated ambiguous types

When the deduplicator finds a structure or union with an ambiguous definition
(different definitions in different TUs), or one that transitively depends on an
ambiguous type, it emits the structure and its dependent types in the child TU
and emits a forward into the parent.  This is all very well, and a user gets a
forward when they try to look it up in the parent, and can go hunting for the
real definition in the children (and this forward can be in places normally
prohibited in C, like an array of forwards)... but now what happens when you
open one of those children? You get a struct in the child... and a forward in
the parent. They are not unified, so a lookup of the type in the parent *still*
hits a forward and you *still* have to do a ctf_lookup_by_name to find the
child!

This is very unpleasant, breaks real code (DTrace really doesn't expect forwards
to be used as much as this, though it has always been possible), and it's only
due to a detail of the ctf_lookup_by_name implementation that we don't end up
with multiple definitions with the same name.  Within a single dict, forwards
and the things they are forwards to are automatically fused together, so that
the forward disappears: we should make the same thing appear to happen in
parent/child relationships too, so that if you have a child dict with a
definition of some ambiguous structure, and you look it up, the forward in the
parent looks just like the struct in the child.

This is best done by having libctf construct a set of *forward aliases* when a
child imports a parent, which alias all forwards in the parent to their
corresponding definitions in the child.  Lookups that yield an aliased ctf_id_t
via any route should always yield the parent's ID (so that you can insert it
into the parent if you want to: lookups from other child dicts will give you the
forward with that ID); lookups *of* the type with that ID should be
transparently redirected to the real concrete type in the child.

This is a bit tricky to implement, since right now libctf simply returns types
extracted from (e.g.) the ctt_type field without transformation.  It's easy to
do the "lookup of alias returns real type" stuff: that's mostly just a bit of
extra magic in ctf_lookup_by_id.  But we also need to consult the alias table
when returning types from any of the places in CTF that can store a ctf_id_t
(ctt_type, cts_type for slices, ct(l)m_type for structures, and cta_contents and
I suppose even cta_index for arrays).  This is not being done at all, and it'll
take a bit of refactoring of libctf to do so.  But this is beneficial anyway,
because it is close to the sort of thing we'll want to do when adding an
intermediate representation to allow us to compactify and uncompactify CTF data
in only one place rather than (as now) scattering it around the whole library.
So doing this will be annoying, but a general net benefit, I think.

We need to do one other thing first: ctf_lookup_by_id takes a ctf_dict_t and
modifies it to point to the parent if the type is found in the parent.  This
must go: the alias table is necessarily in the child, so we must never do things
from the parent's perspective if we started from the child.  We hardly ever use
this "facility" anywhere in any case: most of the time we jump through hoops to
*avoid* changing the ctf_dict_t even though ctf_lookup_by_id is helpfully
changing it.  This is a pervasive change (ctf_lookup_by_id is called a lot), but
largely mechanical, and the linker testsuite already validates (almost?) every
case where making a mistake here might break anything.

## Alternate lookup, ctf_lookup_by_path

ctf_lookup_by_name containing a C decl parser is... clunky. For
language-independent type lookup, and for simpler lookup where the caller
doesn't have to care whether things are pointers or not, we would like to be
able to look up things by something kind of like a filesystem path: foo/bar/baz
would be the equivalent of foo->bar.baz or foo.bar->baz or whatever: it's
unambiguous in any case and easier to construct.

We might want two variants of this one of which takes an array of path elements,
one of which takes a string and a separator (and turns it into an array and
passes it to the first such function).

## Attribute lookup

This needs a libctf API function of some sort.

# Documentation

We need some: in the header file at least, but ideally also in info and manpage,
generated from a single source (possibly the header file?).
