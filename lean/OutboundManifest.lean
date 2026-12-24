/-!
Formal model of the pure rules in `src/rules.rs` and of the seal decision in `src/manifest.rs`.

Text is a list of characters. The `#guard` cases are the ones that the
`*_matches_the_formal_model_cases` tests check against the Rust implementation.
-/

namespace OutboundManifest

/-! ## Body splitting -/

def isBreak (c : Char) : Bool := c == '\n' || c == '\r'

/-- Drops the carriage returns at the end of a line. -/
def trimCr (line : List Char) : List Char :=
  (line.reverse.dropWhile (fun c => c == '\r')).reverse

def isSeparator (line : List Char) : Bool := trimCr line == ['-', '-', '-']

/-- Splits after the first line feed. The second part keeps the line feed. -/
def splitLine : List Char → List Char × List Char
  | [] => ([], [])
  | c :: rest =>
    if c == '\n' then ([], c :: rest)
    else ((c :: (splitLine rest).1), (splitLine rest).2)

theorem splitLine_append (raw : List Char) :
    (splitLine raw).1 ++ (splitLine raw).2 = raw := by
  induction raw with
  | nil => rfl
  | cons c rest ih =>
    unfold splitLine
    split
    . rfl
    . simp [ih]

theorem splitLine_length (raw : List Char) :
    (splitLine raw).2.length ≤ raw.length := by
  have h := congrArg List.length (splitLine_append raw)
  simp only [List.length_append] at h
  omega

/-- Returns the preamble, when a separator exists, and the body. -/
def splitBody (raw : List Char) : Option (List Char) × List Char :=
  match _h : (splitLine raw).2 with
  | [] => if isSeparator (splitLine raw).1 then (some [], []) else (none, raw)
  | c :: rest =>
    if isSeparator (splitLine raw).1 then (some [], (c :: rest).dropWhile isBreak)
    else
      match splitBody rest with
      | (some preamble, body) => (some ((splitLine raw).1 ++ c :: preamble), body)
      | (none, _) => (none, raw)
termination_by raw.length
decreasing_by
  have := splitLine_length raw
  rw [_h] at this
  simp only [List.length_cons] at this
  omega

/-- Without a separator, the whole text is the body. -/
theorem body_is_raw_without_separator (raw : List Char)
    (h : (splitBody raw).1 = none) : (splitBody raw).2 = raw := by
  unfold splitBody at h ⊢
  split at h <;> split at h <;> simp_all
  split at h <;> simp_all

/-- The body is always the end of the raw text, so nothing is rewritten. -/
theorem body_is_suffix (raw : List Char) : (splitBody raw).2 <:+ raw := by
  induction hn : raw.length using Nat.strongRecOn generalizing raw with
  | _ n ih =>
    have whole := splitLine_append raw
    unfold splitBody
    split
    . split
      . exact List.nil_suffix
      . exact List.suffix_refl raw
    . rename_i c rest h
      have tail : c :: rest <:+ raw := ⟨(splitLine raw).1, by rw [← h]; exact whole⟩
      have shorter := tail.length_le
      simp only [List.length_cons] at shorter
      split
      . exact (List.dropWhile_suffix _).trans tail
      . have inner := ih rest.length (by omega) rest rfl
        split
        . rename_i preamble body eq
          rw [eq] at inner
          exact inner.trans ((List.suffix_cons c rest).trans tail)
        . exact List.suffix_refl raw

def split (raw : String) : Option String × String :=
  let parts := splitBody raw.toList
  (parts.1.map String.ofList, String.ofList parts.2)

#guard split "body\n" == (none, "body\n")
#guard split "memo\n---\nbody\n" == (some "memo\n", "body\n")
#guard split "memo\r\n---\r\n\r\nbody" == (some "memo\r\n", "body")
#guard split "---\nk: v\n---\nbody" == (some "", "k: v\n---\nbody")
#guard split "a\n---\nb\n---\nc" == (some "a\n", "b\n---\nc")
#guard split "a\n--- \nb" == (none, "a\n--- \nb")
#guard split "a\n---" == (some "a\n", "")
#guard split "" == (none, "")

/-! ## Placeholders -/

def occurs (marker value : List Char) : Bool :=
  marker.isPrefixOf value || match value with
    | [] => false
    | _ :: rest => occurs marker rest

def lower (value : String) : List Char := value.toList.map Char.toLower

def placeholders : List String :=
  ["TODO", "TBD", "FIXME", "{{", "}}", "<insert", "[要確認]"]

/-- `<insert` is compared in lowercase, and the other markers exactly. -/
def comparable (marker value : String) : List Char :=
  if marker == "<insert" then lower value else value.toList

def placeholderHits (value : String) (allow : List String) : List String :=
  placeholders.filter fun marker =>
    occurs marker.toList (comparable marker value) &&
      !allow.any fun allowed => comparable marker allowed == marker.toList

/-- A marker in the text is reported unless it is allowed. -/
theorem marker_is_reported {marker value : String} {allow : List String}
    (known : marker ∈ placeholders)
    (found : occurs marker.toList (comparable marker value) = true)
    (denied : (allow.any fun allowed => comparable marker allowed == marker.toList) = false) :
    marker ∈ placeholderHits value allow := by
  simp only [placeholderHits, List.mem_filter, found, denied]
  exact ⟨known, rfl⟩

#guard placeholderHits "TODO {{ x }}" [] == ["TODO", "{{", "}}"]
#guard placeholderHits "TODO {{ x }}" ["{{", "}}"] == ["TODO"]
#guard placeholderHits "<INSERT name>" [] == ["<insert"]
#guard placeholderHits "<insert name>" ["<Insert"] == []
#guard placeholderHits "todo" [] == []

/-! ## Email addresses -/

/-- Models the ASCII part of the characters that the implementation forbids. -/
def forbiddenInAddress (c : Char) : Bool :=
  c.toNat ≤ 32 || c.toNat == 127 || [',', ';', '<', '>', '"', '\\'].contains c

def labels : List Char → List (List Char)
  | [] => [[]]
  | c :: rest =>
    if c == '.' then [] :: labels rest
    else match labels rest with
      | [] => [[c]]
      | label :: others => (c :: label) :: others

def labelValid (label : List Char) : Bool :=
  !label.isEmpty && label.head? != some '-' && label.getLast? != some '-'

def emailValid (address : List Char) : Bool :=
  let localPart := address.takeWhile (fun c => c != '@')
  match address.dropWhile (fun c => c != '@') with
  | [] => false
  | _ :: domain =>
    (labels localPart).all (fun part => !part.isEmpty) && !domain.contains '@' &&
      !address.any forbiddenInAddress && 2 ≤ (labels domain).length &&
      (labels domain).all labelValid

/-- An accepted address cannot break a header or add a second recipient. -/
theorem valid_email_has_no_forbidden_character {address : List Char}
    (h : emailValid address = true) : ∀ c ∈ address, forbiddenInAddress c = false := by
  unfold emailValid at h
  dsimp only at h
  split at h
  . cases h
  . simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
    intro c member
    have none := h.1.1.2
    rw [List.any_eq_false] at none
    simpa using none c member

#guard emailValid "person+tag@sub.example.co.jp".toList
#guard ["a@.", "a@.com", "a@example.", "a@b..c", "a@b.com;x", "<a@b.com>", "a b@c.d", "a@b@c.d",
    ".a@example.com", "a..b@example.com", "a@example.-com", "a@localhost", "@b.c", "a"].all
  fun address => !emailValid address.toList

/-! ## Approval age, in nanoseconds since the epoch -/

def ageAccepted (approvedAt now limit : Int) : Bool :=
  approvedAt ≤ now && now - approvedAt ≤ limit

theorem future_approval_is_rejected {approvedAt now limit : Int} (h : now < approvedAt) :
    ageAccepted approvedAt now limit = false := by
  simp [ageAccepted]; omega

theorem limit_is_inclusive {approvedAt limit : Int} (h : 0 ≤ limit) :
    ageAccepted approvedAt (approvedAt + limit) limit = true := by
  simp [ageAccepted]; omega

theorem expired_approval_stays_expired {approvedAt now later limit : Int}
    (past : approvedAt ≤ now) (h : ageAccepted approvedAt now limit = false)
    (le : now ≤ later) : ageAccepted approvedAt later limit = false := by
  simp [ageAccepted] at h ⊢; omega

/-! ## Sealing and verification -/

/-- A manifest with its current content digest and the digest of its approval. -/
structure State (Digest : Type) where
  content : Digest
  approved : Option Digest

variable {Digest : Type} [DecidableEq Digest]

def sealContent (state : State Digest) (expected : Digest) (reseal : Bool) : Option (State Digest) :=
  if expected = state.content ∧ (state.approved = none ∨ reseal = true) then
    some { state with approved := some state.content }
  else none

def verify (state : State Digest) : Bool := state.approved == some state.content

/-- Sealing approves exactly the digest that the user reviewed. -/
theorem seal_approves_the_reviewed_digest {state sealed : State Digest} {expected : Digest}
    {reseal : Bool} (h : sealContent state expected reseal = some sealed) :
    sealed.approved = some expected ∧ verify sealed = true := by
  unfold sealContent at h
  split at h
  . rename_i ok
    cases h
    simp [verify, ok.1]
  . cases h

/-- An approval is replaced only on request. -/
theorem approval_is_not_replaced_silently {state : State Digest} {expected : Digest}
    (h : state.approved ≠ none) : sealContent state expected false = none := by
  simp [sealContent, h]

/-- A changed digest never verifies against the earlier approval. -/
theorem changed_content_fails {state : State Digest} {content : Digest}
    (ok : verify state = true) (changed : content ≠ state.content) :
    verify { state with content := content } = false := by
  simp [verify] at ok ⊢
  rw [ok]
  simpa using changed.symm

end OutboundManifest
