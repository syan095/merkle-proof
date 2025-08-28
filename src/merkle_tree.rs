//! Simple implementation of the Merkle tree and Merkle Proof algorithm

use std::fmt::Display;

use parity_scale_codec::{Decode, Encode};

use crate::hash::Hash;

#[derive(Debug, Clone, Encode, Decode, PartialEq, Eq)]
pub struct MerkleTree {
    leaves: Vec<Hash>,
    internal: Vec<Hash>,
}

impl MerkleTree {
    pub fn root(&self) -> Option<Hash> {
        self.internal.last().cloned()
    }

    pub fn leaves(&self) -> &[Hash] {
        &self.leaves
    }

    pub fn from_leaves(leaves: Vec<Hash>) -> Self {
        let mut internal = vec![];

        // Fill up the internal nodes of the Merkle tree
        let mut layer_input = leaves.clone();
        let mut layer_output = vec![];

        while layer_input.len() > 1 {
            for i in (0..layer_input.len()).step_by(2) {
                let left = layer_input[i].clone();
                let right = layer_input[if i >= (layer_input.len() - 1) {
                    i
                } else {
                    i + 1
                }]
                .clone();
                layer_output.push(Hash::combine(left, right));
            }

            // Store calculated layer, reset variables for the next layer
            internal.extend(layer_output.clone());
            layer_input = layer_output;
            layer_output = vec![];
        }

        MerkleTree { leaves, internal }
    }

    pub fn generate_proof(&self, idx: usize) -> Option<MerkleTreeProof> {
        if idx > self.leaves.len() {
            return None;
        }

        let mut siblings = vec![];

        let sibling = |idx: usize, offset: usize, array: &Vec<Hash>| -> Sibling {
            let (dir, mut idx) = if idx % 2 == 0 {
                (LeftOrRight::Right, offset + idx + 1)
            } else {
                (LeftOrRight::Left, offset + idx - 1)
            };

            if idx >= array.len() {
                idx -= 1;
            }

            // println!("dir {} idx: {}", dir, idx,);

            Sibling {
                direction: dir,
                hash: array[idx].clone(),
            }
        };

        // First push the leaf sibling
        siblings.push(sibling(idx, 0, &self.leaves));

        let mut layer_start = 0;
        let mut layer_len = self.leaves.len().div_ceil(2);
        let mut internal_idx = idx / 2;
        while layer_len > 1 {
            siblings.push(sibling(internal_idx, layer_start, &self.internal));
            layer_start += layer_len;
            layer_len = layer_len.div_ceil(2);
            internal_idx /= 2;
        }

        Some(MerkleTreeProof { siblings })
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum LeftOrRight {
    Left,
    Right,
}
impl Display for LeftOrRight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::Left => "Left ",
                Self::Right => "Right",
            }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sibling {
    // Direction of this sibling
    direction: LeftOrRight,
    // Hash of this sibling
    hash: Hash,
}
impl Display for Sibling {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Sibling: {}: {}", self.direction, self.hash)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleTreeProof {
    pub siblings: Vec<Sibling>,
}
impl Display for MerkleTreeProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.siblings.iter().for_each(|s| {
            let _ = writeln!(f, "{s}");
        });
        Ok(())
    }
}

impl MerkleTreeProof {
    pub fn verify(&self, tx: &Hash, root: &Hash) -> bool {
        let mut current_hash = tx.clone();
        self.siblings
            .iter()
            .for_each(|Sibling { direction, hash }| match direction {
                LeftOrRight::Left => {
                    current_hash = Hash::combine(hash.clone(), current_hash.clone())
                }
                LeftOrRight::Right => {
                    current_hash = Hash::combine(current_hash.clone(), hash.clone())
                }
            });

        current_hash == *root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_tree() -> MerkleTree {
        MerkleTree::from_leaves(vec![
            Hash::double_sha256(b"tx1"),
            Hash::double_sha256(b"tx2"),
            Hash::double_sha256(b"tx3"),
            Hash::double_sha256(b"tx4"),
            Hash::double_sha256(b"tx5"),
        ])
    }

    #[test]
    fn can_create_merkle_tree() {
        let tree = test_tree();

        tree.leaves().iter().for_each(|h| println!("Leaf: {}", h));
        tree.internal.iter().for_each(|h| println!("Intl: {}", h));

        assert_eq!(
            tree.root().unwrap(),
            Hash::try_from_hex("b2f6f41fe6e74ccab7d63b5893c855802fe10e47d2e9dda5cf6fec39783e98da")
                .unwrap()
        );
    }

    #[test]
    fn can_get_merkle_tree_proof() {
        let tree = test_tree();

        let proof = tree.generate_proof(2).unwrap();
        println!("{proof}");

        assert_eq!(
            proof,
            MerkleTreeProof {
                siblings: vec![
                    Sibling {
                        direction: LeftOrRight::Right,
                        hash: Hash::try_from_hex(
                            "4746dc9c16f97469fa45710394c4a0e2f29226efc04cab47c29ce579ae19a74e"
                        )
                        .unwrap(),
                    },
                    Sibling {
                        direction: LeftOrRight::Left,
                        hash: Hash::try_from_hex(
                            "89c76c3eb6cab8c3a04c759a445fc64a8e09cf8b3035be4183244a4e714ee75b"
                        )
                        .unwrap(),
                    },
                    Sibling {
                        direction: LeftOrRight::Right,
                        hash: Hash::try_from_hex(
                            "fd817d5126a37305d265ef4adc9e073debe637c8e0d922570b852d58f9bdfb53"
                        )
                        .unwrap(),
                    }
                ]
            }
        );
    }

    #[test]
    fn can_verify_tx_with_merkle_tree_proof() {
        let tree = test_tree();
        let proof = tree.generate_proof(2).unwrap();

        let tx = tree.leaves()[2].clone();
        let root = tree.root().unwrap();
        assert!(proof.verify(&tx, &root));

        let wrong_tx = Hash::double_sha256(b"tx6");
        assert!(!proof.verify(&wrong_tx, &root));
    }
}
