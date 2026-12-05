#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Login,
    Card,
    Identity,
    Note,
    SshKey,
}

#[derive(Clone, Debug)]
pub struct ListEntry {
    pub id: String,
    pub name: String,
    pub user: Option<String>,
    pub folder: Option<String>,
    pub uris: Vec<String>,
    pub kind: Kind,
    pub favorite: bool,
    pub reprompt: bool,
    pub has_totp: bool,
}
