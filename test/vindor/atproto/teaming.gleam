//// From Vindor's `vindor/server/src/vindor/atproto/teaming.gleam` (commit
//// a4182d4): only the collection names, which `oauth.default_scope` uses.
//// The record decoders are left out.

pub const nsid_profile = "io.vindor.teaming.profile"

pub const nsid_looking_for = "io.vindor.teaming.lookingFor"

pub const nsid_interest = "io.vindor.teaming.interest"

pub const nsid_team = "io.vindor.teaming.team"

pub const nsid_membership = "io.vindor.teaming.membership"

pub const collections = [
  nsid_profile, nsid_looking_for, nsid_interest, nsid_team, nsid_membership,
]
