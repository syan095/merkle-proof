/// Example of simple transactions to fill up a block
use parity_scale_codec::{Decode, Encode};

pub type AccountId = u64;
pub type Amount = u64;
pub type Nonce = u32;

#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Transaction {
    pub signer: Option<(AccountId, Nonce)>,
    pub action: Action,
}

#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    Mint {
        to: AccountId,
        amount: Amount,
    },
    Burn {
        from: AccountId,
        amount: Amount,
    },
    Transfer {
        from: AccountId,
        to: AccountId,
        amount: Amount,
    },
    Stake {
        user: AccountId,
        amount: Amount,
    },
    Withdraw {
        user: AccountId,
        amount: Amount,
    },
}
