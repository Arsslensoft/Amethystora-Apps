//! What a person reads, through the catalogs of the shell programs (text domain `amethystora`), as the phone link's.

/// A sentence in the person's language. The English is the key.
pub fn tr(msgid: &str) -> String {
    glib::dgettext(Some("amethystora"), msgid).to_string()
}

/// `tr` with its `{name}` placeholders filled in
pub fn trf(msgid: &str, values: &[(&str, &str)]) -> String {
    values.iter().fold(tr(msgid), |text, (name, value)| text.replace(&format!("{{{name}}}"), value))
}
