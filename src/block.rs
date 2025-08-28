//! Simple block that contains transactions and some metadata

use parity_scale_codec::{Decode, Encode};

use crate::{
    hash::Hash,
    merkle_tree::{MerkleTree, MerkleTreeProof},
    transactions::Transaction,
};

pub type BlockNumber = u64;

#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq)]
pub struct Block {
    blocknumber: BlockNumber,
    transactions: Vec<Transaction>,
    merkle_tree: MerkleTree,
    parent_blockhash: Hash,
    blockhash: Hash,
}

impl Block {
    pub fn blocknumber(&self) -> BlockNumber {
        self.blocknumber
    }
    pub fn transactions(&self) -> &[Transaction] {
        &self.transactions
    }
    pub fn parent_blockhash(&self) -> Hash {
        self.parent_blockhash.clone()
    }
    pub fn blockhash(&self) -> Hash {
        self.blockhash.clone()
    }

    pub fn new(
        parent_blockhash: Hash,
        blocknumber: BlockNumber,
        transactions: Vec<Transaction>,
    ) -> Self {
        let merkle_tree =
            MerkleTree::from_leaves(transactions.iter().map(|t| t.clone().into()).collect());
        let mut bytes = vec![];
        bytes.extend_from_slice(&blocknumber.to_le_bytes());
        bytes.extend_from_slice(&merkle_tree.root().unwrap_or_default().as_bytes());
        bytes.extend_from_slice(&parent_blockhash.as_bytes());
        let blockhash = Hash::sha256(&bytes);

        Block {
            blocknumber,
            transactions,
            merkle_tree,
            parent_blockhash,
            blockhash,
        }
    }

    pub fn merkle_tree_root(&self) -> Option<Hash> {
        self.merkle_tree.root()
    }

    pub fn generate_proof(&self, tx: &Transaction) -> Option<MerkleTreeProof> {
        let tx_hash: Hash = tx.clone().into();

        self.merkle_tree.generate_proof(
            self.merkle_tree
                .leaves()
                .iter()
                .position(|leaf| *leaf == tx_hash)?,
        )
    }

    pub fn verify_transaction(&self, tx: &Transaction) -> bool {
        let root = self.merkle_tree.root().unwrap();
        let tx_hash: Hash = tx.clone().into();
        if let Some(proof) = self.generate_proof(tx) {
            proof.verify(&tx_hash, &root)
        } else {
            false
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::transactions::{AccountId, Action, Amount};

    const ALICE: u64 = 1u64;
    const BOB: u64 = 2u64;
    const CHARLIE: u64 = 3u64;

    fn genesis_accounts() -> Vec<(AccountId, Amount)> {
        vec![(ALICE, 1_000_000), (BOB, 5_000_000)]
    }

    fn genesis_block(genesis_accounts: Vec<(AccountId, Amount)>) -> Block {
        Block::new(
            Hash::default(),
            0u64,
            genesis_accounts
                .into_iter()
                .map(|(to, amount)| Transaction {
                    signer: None,
                    action: Action::Mint { to, amount },
                })
                .collect(),
        )
    }

    #[test]
    fn merkle_proof_works_for_block_transactions() {
        let genesis = genesis_block(genesis_accounts());

        let good_tx = Transaction {
            signer: Some((ALICE, 1)),
            action: Action::Transfer {
                from: ALICE,
                to: BOB,
                amount: 1000,
            },
        };
        let bad_tx = Transaction {
            signer: Some((ALICE, 1)),
            action: Action::Transfer {
                from: ALICE,
                to: BOB,
                amount: 1001,
            },
        };

        let block = Block::new(
            genesis.blockhash(),
            1,
            vec![
                good_tx.clone(),
                Transaction {
                    signer: Some((BOB, 1)),
                    action: Action::Transfer {
                        from: BOB,
                        to: CHARLIE,
                        amount: 5000,
                    },
                },
                Transaction {
                    signer: Some((CHARLIE, 1)),
                    action: Action::Transfer {
                        from: BOB,
                        to: CHARLIE,
                        amount: 3000,
                    },
                },
                Transaction {
                    signer: Some((ALICE, 1)),
                    action: Action::Stake {
                        user: ALICE,
                        amount: 1000,
                    },
                },
                Transaction {
                    signer: Some((BOB, 2)),
                    action: Action::Withdraw {
                        user: BOB,
                        amount: 500,
                    },
                },
            ],
        );

        // cannot generate proof for Tx not included in the block.
        assert!(block.generate_proof(&bad_tx).is_none());

        let good_proof = block
            .generate_proof(&good_tx)
            .expect("Tx must be included in the block");
        assert!(
            good_proof.verify(
                &good_tx.clone().into(),
                &block
                    .merkle_tree_root()
                    .expect("Merkle tree must have a root")
            )
        );

        assert!(!block.verify_transaction(&bad_tx));
        assert!(block.verify_transaction(&good_tx));
    }
}
