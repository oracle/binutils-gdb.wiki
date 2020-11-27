# Nick Alcock's TODO list for libctf and CTF file format

(Utterly unofficial, off-top-of-head, not a promise etc)

(needs reformatting, probably looks horrible right now since this is not really
in markdown yet.)

Roughly listed in the order I plan to do them. Generally each is a blocker for
the ones below, but not always (e.g. LZMA-compression is quite easy to add
without doing any of the rest, as is Burrows-Wheelerizing things, and is
probably a good thing for someone else to try).

(Backtrace section not documented at all yet, but it will happen.)

# Outright bugs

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

# Missing features

## Add caching to ctf_archive_iter

ctf_archive_next exploits the new dict caching machinery, but ctf_archive_iter
doesn't.  Fix this (probably by re-expressing ctf_archive_iter in terms of
ctf_archive_next).

## warn when the linker will silently throw away outdated info sections

When linking discovers a v3 CTF input with a nonzero-size func info section but
no CTF_F_NEWFUNCINFO flag, we should warn, since libctf will discard it (yes, it
always did, but it is now surprising that it does so because it does now claim
that it can handle the func info section.)

# Lookup improvements

## ctf_lookup_by_symbol_name

We know our symbol table and often (when indexed lookups are in use) we are
actually working using symbol names, looking up the passed-in symidx in
the symtab and working from there.  It's ridiculous that we don't have a
ctf_lookup_by_symbol_name so that users can use the symbol name if they
want to, not just the symbol index.

## CTF type lookup and ctf_lookup_by_name

This is the function which contains a halfwitted C decl parser so you can pass
it things like foo * or foo->bar.baz and get back the right ctf_id_t. It has
several deficits. The parser isn't very good, but it's not the real problem:
it's good enough for what it does. The problems lie elsewhere:

 - If you look up foo *, we have to look up foo by name and then hunt for a
   pointer to it.  We do this with ctf_ptrtab, which points from types to
   pointers to them: but this is constructed at ctf_open time, so it only
   contains pointers in *this dict*. If foo * is in a child dict, it is never
   found and the lookup fails, even if the lookup was done from the perspective
   of the child in the first place.  The solution is to have another array,
   ctf_pptrtab, which is populated in children after a parent is imported:
   it's a copy of the parent's ctf_ptrtab with elements that are pointed to
   by types in children adjusted to point to those types instead.

 - If there is a data object or variable foo, you'd expect to be able to look up
   'foo' to get its type, or e.g. foo->bar if it's a pointer to a structure
   containing a field 'bar'.  You can't.  DTrace has extra code just to do
   this. This seems wrong, and it's easy to fix.

 - The compiler emits anonymous structs and unions like this:

     3: struct foo (size 0x20)
        [0x0] (ID 0x3) (kind 6) struct foo (aligned at 0x8)
            [0x0] (ID 0x6) (kind 3) const char * name (aligned at 0x8)
            [0x40] (ID 0x2) (kind 10) int_example discriminator (aligned at 0x4)
            [0x80] (ID 0x7) (kind 3) struct foo * self (aligned at 0x8)
            [0xc0] (ID 0x8) (kind 7) union  (aligned at 0x4)
                [0xc0] (ID 0x9) (kind 8) enum e e (aligned at 0x4)
                [0xc0] (ID 0x1) (kind 1) int e_as_i:32 (aligned at 0x4, format 0x1, offset:bits 0x0:0x20)

   Nothing in libctf knows how to traverse these things (in particular, you
   can't look up things in them via ctf_lookup_by_name at all, or via member
   lookup): while finding a way of doing it is a little difficult, it is worth
   doing because the alternative is to fuse the anonymous unions into their
   containing struct/union, losing their identity entirely.

## enum member lookup

Wei-min reports that this may be broken. Cause unknown as yet.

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

# libctf testsuite

We'd like to test ctf_symbol_next in all three cases (dynamic symtab, indexed
symtab, unindexed symtab). Even ld -r tests only test the indexed and unindexed
cases, not dynamic...

# General API improvements

## (speculative) better error handling

It would be nice to be able to do chains of lookups and know after you've done
them all that "these all failed because of ERROR", without having all the later
operations overwrite the earlier error with -ECTF_BADID.

Having a separate ctf_query_errno, updated exactly when ctf_errno is except not
updated if the input type to a query operation is (ctf_id_t) -1, would implement
this.  May be contentious... on hold for now.

# libctf intermediate representation

The degree of reduplication in ctf-types.c and ctf-create.c has become
intolerable: we have extra paths for small structs, big structs, *and* dynamic
types now, so many code paths are replicated three times over: and if we added
more variations in the ctf_type_t layout, as planned above, this would make
things exponentially messier.

So we can refactor things to avoid this reduplication, centralize all the
file-format-specific stuff in one place, and permit nearly-arbitrary file format
changes, upgrading and downgrading etc. We can do this by declaring that the
largest form of the latest version of of ctf_type_t (i.e. ctf_type_t itself), as
well as the latest versions of ctf_lmember_t etc, are an intermediate
representation: rather than handling all the other forms on the fly in every
function, we have a ctf_expand() that takes a ctf_file_t and all its vlen,
translates it from whatever format it's in (v1, v3, v4 ctf_stype_t, whatever)
into a v4 ctf_type_t and largest-format, and returns that in a new dynamically
allocated lump allocated out of a pool for such things (so that any given type
is allocated only once, saving time), and a ctf_shrink() that goes the other way
in dynamic containers, returning an error code if you try to collapse something
requiring v4 into a v3 file, etc: then everything that needs to work over CTF
types can work over the latest file format version, and we can add complex new
packing requirements and file format complexity without making having to change
anything other than ctf_expand and ctf_shrink.

# Format v4 improvements

## Properly denote the names of sections used in CTF dicts

Right now, we are forced to guess whether the string and symbol table sections
the CTF consumer uses are the same as those used by the producer, via a header
flag in the preamble.  Replace this with header fields giving the section names
(which will probably have to be stored in the CTF strtab simply because they'll
be needed to get hold of the external strtab), so we can be sure of always
agreeing between producer and consumer.

## Drop CTF archives inside .ctf sections

New scheme (still under design) allowing the linker to cease producing CTF
archives inside ELF objects when conflicting types are present: instead, labels
gain the new semantics of imposing namespaces over the types they contain, and
each TU gets a labelled region of type space of its own. With a bit of trickery
we can make this transparent to users (except that they don't need to
ctf_import() the parent container any more, but that's OK, that is compatibly
signalled by not giving the child ctf_file_t's a parent label.)

## Make the variable section redundant

It can be made redundant to the data object section given one format change, a
new header field that gives an index to add to all indexes in the object index
section.  You can then have a single data object section that contains both
indexes less than the boundary (in the symtab), and indexes above the boundary
(covered by the object index). Sort the object index section into ascending
order by name and migrate variable section entries into it, and you have
supplanted the variable section. Do the same with the function info and its
index and you have the same feature for functions.

## Unify data object and function info sections

Not only do these sections have names it is downright impossible to keep
straight, they are redundant: now we store all function prototypes in the type
section as CTF_K_FUNCTION symbols, a function symbol is in all useful respects
just a data symbol with a different type, and storing them in separate sections
just makes everything more complex to no end.

Unify them into one overarching symtab section.

## Type section compactness improvements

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
kinds < 16, ctt_size/ctt_type that fit within 16 bits, and a suff can use this
representation. Because it does not overlap the ctf_stype_t, this requires
considerable rejigging of libctf to essentially introduce an intermediate
representation we can work on instead of working in the raw type array, but the
savings are significant for most containers (since most frequently-referenced
types have low values), and dropping alignment requirements allows further
flexibility elsewhere. But saving most space with this requires new structure
members: Add new pre-emission optimization phase that shuffles type IDs so that
frequently-referenced types end up at low IDs, and the types citing them can use
ctf_ttype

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
  unsigned short ctm_type;      /* Reference to type of member.  */
  unsigned short ctm_offset;    /* Offset of this member in bits.  */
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
  unsigned short ctm_type;      /* Reference to type of member.  */
  unsigned short ctm_offset;    /* Offset of this member in bits.  */
  unsigned short ctm_name;      /* Reference to name in string table.  */
} ctf_smember_t;
</pre>
(This structure is not naturally aligned, so requires code changes to allow
non-aligned type arrays. This is planned in any case, because we need it for
ctf_ttype_t above.)

This will usually only be possible when all structure members appear within the
intenal string table, but this is the common case anyway. Because the strtab is
sorted, this will usually also only work if conventional C structure names with
constant prefixes within a structure are present. (A non-format-changing
enhancement to the strtab writer may attempt to keep strings that encode a
single structure's members together to increase the chance that this
optimization is possible, but it is possible this will hurt compression more
than it gains in compactness. It can be done by grouping strings in the atoms
table into 'generations', incrementing the generation counter every time a
structure is started and more than 2^15 bytes of strings have been written out
in this generation, and emitting strtab entries in N passes, one generation at a
time.)

Another possible enhancement rolled in from the strtab chunking code, which
again may hurt compression and never be implemented: once we know the size of
the internal and external string tables, we can shrink the offsets of all string
references in the CTF format correspondingly: doing it on a bit-tight basis is
ridiculous but we can certainly arrange to use 24-bit offsets if the strtabs do
not exceed 2^23 bytes in size, and 16-bit offsets if the strtabs do not exceed
2^15. This saves one byte per type, structure member, etc for nearly all CTF
dictionaries (even without the structure member optimizations above), and two
bytes per type for smaller ones.

Another roll-in from the strtab chunking work: if we arrange to move the
external strtab bit into the LSB rather than the MSB on little-endian hosts, we
can determine whether a string is in the external strtab by inspecting the first
byte of all string offsets. (The endian-swapping code can flip this easily). We
can then track the sizes of the external and internal strtrabs independently and
use different offset sizes depending on which table this is a reference to! We
can also reduce the average size of most offsets by constructing a mapping from
offset to index at open time (treating the strtabs as arrays) and storing
indexes instead: as this costs time, we indicate it with a flag in the header
(or rather two, one per strtab) and only do it if it will reduce the offset size
for this dictionary.

With all these optimizations simultaneously in force, structure members and
generic type table entries drop to half their present size.

## Allow types in parent dicts to cite types in child dicts

We could do with a way to allow types in parent dicts to cite types in children
(the opposite of the normal way of things) to allow us to have cycles with a few
conflicting members without having to demote the entire cycle into per-TU
children (possibly a major source of type duplication).  We can do this by
having a new flag meaning "look in children" in the ctt_info: named types can
enable this, and if enabled, children with a type with the same name get that
type used instead.  (I still can't see a way to make this work for unnamed
types, but most types this applies to have names.)

## Some new type kinds

### CTF_K_DELTA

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
  uint32_t ctlm_new_sizehi;
  uint32_t ctlm_new_sizelo;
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
  uint32_t offset_deltalo;
  int32_t offset_deltahi;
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

### CTF_K_NAME

This reference type just specifies a new named type with a definition (and kind)
identical to some other type. It is *not* the same as a CTF_K_TYPEDEF because,
like CTF_K_SLICE or CTF_K_*_DELTA, it is not visible to the lookup API.  It's
especially useful for big types like function types or structs.  It's possible
we could merge this into CTF_K_DELTA (with a zero-length list).

# Compression improvements

Introduce LZMA compression (easy, but what happens if the consumers do not have
a binutils linked against liblzma? needs some thought. What happens with
.gnu_debugdata, which is defined to be LZMA-compressed?)

Try Burrows-Wheeler compression of everything (or of just the strtab) before
compression. Given that Burrows-Wheeler helps almost any compressor (bzip2 was
nothing but Burrows-Wheeler and RLE) it might help a lot (but the time cost
might be too high).

Introduce a "trial serialization" phase, where we make trial decisions, try
compressing, then adjust them and see if the compression improves.  Relatively
expensive, but might have considerable gains someitmes.  (Current decisions we
might adjust: the index / pad tradeoff for indexed symtab sections.)
