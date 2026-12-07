#![allow(dead_code, reason = "not all state sizes are used by every feature")]
use ark_ff::PrimeField;

/// The additional tables of the optimized Poseidon permutation.
///
/// The partial rounds only apply the S-box to the first state element. This makes it possible to rewrite them
/// such that each partial round adds a single round constant and multiplies with a sparse matrix (`2T - 1`
/// multiplications) instead of adding `T` round constants and multiplying with the dense MDS matrix (`T^2`
/// multiplications). The tables are derived from the MDS matrix and the round constants, see Appendix B of
/// [eprint.iacr.org/2019/458](https://eprint.iacr.org/2019/458).
pub(crate) struct OptimizedTables<F: PrimeField, const T: usize, const ROUNDS_P: usize> {
    /// Replaces the MDS matrix in the last of the first full rounds, in row-major order.
    pub(crate) pre_mds: &'static [[F; T]; T],
    /// Added to the state after the multiplication with `pre_mds`.
    pub(crate) pre_rc: &'static [F; T],
    /// The constant added to the first state element after the S-box of each partial round.
    pub(crate) partial_rc: &'static [F; ROUNDS_P],
    /// The first row of the sparse matrix of each partial round.
    pub(crate) sparse_row: &'static [[F; T]; ROUNDS_P],
    /// The first column of the sparse matrix of each partial round. Apart from the first row and the first
    /// column, the sparse matrix is the identity matrix.
    pub(crate) sparse_col: &'static [[F; T]; ROUNDS_P],
}

/// A struct representing the Poseidon permutation.
pub(crate) struct PoseidonPermutation<
    F: PrimeField,
    const T: usize,
    const D: u64,
    const ROUNDS_F: usize,
    const ROUNDS_P: usize,
> {
    /// The `T x T` MDS matrix, in row-major order.
    mds: &'static [[F; T]; T],
    /// The round constants of the full rounds.
    round_constants_full: &'static [[F; T]; ROUNDS_F],
    /// The round constants of the partial rounds.
    round_constants_partial: &'static [[F; T]; ROUNDS_P],
    /// The tables of the optimized permutation.
    optimized: OptimizedTables<F, T, ROUNDS_P>,
}

impl<F: PrimeField, const T: usize, const D: u64, const ROUNDS_F: usize, const ROUNDS_P: usize>
    PoseidonPermutation<F, T, D, ROUNDS_F, ROUNDS_P>
{
    /// Creates a new instance of the Poseidon permutation with given parameters
    pub const fn new(
        mds: &'static [[F; T]; T],
        round_constants_full: &'static [[F; T]; ROUNDS_F],
        round_constants_partial: &'static [[F; T]; ROUNDS_P],
        optimized: OptimizedTables<F, T, ROUNDS_P>,
    ) -> Self {
        const {
            assert!(T >= 2, "unsupported state size T");
            assert!(D % 2 == 1, "D must be odd");
            assert!(
                ROUNDS_F % 2 == 0 && ROUNDS_F >= 2,
                "ROUNDS_F must be even and non-zero"
            );
            assert!(ROUNDS_P >= 1, "ROUNDS_P must be non-zero");
        }

        Self {
            mds,
            round_constants_full,
            round_constants_partial,
            optimized,
        }
    }

    fn sbox(input: &mut [F; T]) {
        input.iter_mut().for_each(Self::single_sbox);
    }

    fn single_sbox(input: &mut F) {
        match D {
            3 => {
                let input2 = input.square();
                *input *= input2;
            }
            5 => {
                let input2 = input.square();
                let input4 = input2.square();
                *input *= input4;
            }
            7 => {
                let input2 = input.square();
                let input4 = input2.square();
                *input *= input4;
                *input *= input2;
            }
            _ => {
                *input = input.pow([D]);
            }
        }
    }

    /// The multiplication of the state (as a column vector) with a dense matrix.
    fn matmul(mat: &[[F; T]; T], state: &mut [F; T]) {
        let input = *state;
        for (out, row) in state.iter_mut().zip(mat.iter()) {
            *out = row.iter().zip(input.iter()).map(|(m, s)| *m * s).sum();
        }
    }

    /// The multiplication of the state (as a column vector) with a matrix which is the identity matrix, except
    /// for its first row and its first column.
    fn matmul_sparse(row: &[F; T], col: &[F; T], state: &mut [F; T]) {
        let first = state[0];
        let mut acc = row[0] * first;
        for ((s, r), c) in state.iter_mut().zip(row).zip(col).skip(1) {
            acc += *r * *s;
            *s += *c * first;
        }
        state[0] = acc;
    }

    /// The round constant addition of the Poseidon permutation.
    pub fn add_rc(state: &mut [F; T], rc: &[F; T]) {
        for (s, rc) in state.iter_mut().zip(rc.iter()) {
            *s += rc;
        }
    }

    /// One full round of the Poseidon permutation.
    pub fn full_round(&self, state: &mut [F; T], rc: &[F; T]) {
        Self::add_rc(state, rc);
        Self::sbox(state);
        Self::matmul(self.mds, state);
    }

    /// One partial round of the Poseidon permutation.
    pub fn partial_round(&self, state: &mut [F; T], rc: &[F; T]) {
        Self::add_rc(state, rc);
        Self::single_sbox(&mut state[0]);
        Self::matmul(self.mds, state);
    }

    /// Performs the Poseidon Permutation on the given state, using the optimized partial rounds.
    ///
    /// The result is identical to [`Self::permutation_plain_in_place`].
    pub fn permutation_in_place(&self, state: &mut [F; T]) {
        let (first, last) = self.round_constants_full.split_at(ROUNDS_F / 2);
        let opt = &self.optimized;

        // First set of full rounds. The last one already moves the state into the representation of the
        // optimized partial rounds.
        for (i, rc) in first.iter().enumerate() {
            Self::add_rc(state, rc);
            Self::sbox(state);
            if i + 1 == first.len() {
                Self::matmul(opt.pre_mds, state);
                Self::add_rc(state, opt.pre_rc);
            } else {
                Self::matmul(self.mds, state);
            }
        }

        // Partial rounds
        for ((rc, row), col) in opt
            .partial_rc
            .iter()
            .zip(opt.sparse_row)
            .zip(opt.sparse_col)
        {
            Self::single_sbox(&mut state[0]);
            state[0] += rc;
            Self::matmul_sparse(row, col, state);
        }

        // Remaining full rounds
        for rc in last {
            self.full_round(state, rc);
        }
    }

    /// Performs the Poseidon Permutation on the given state, using the optimized partial rounds.
    ///
    /// The result is identical to [`Self::permutation_plain`].
    pub fn permutation(&self, input: &[F; T]) -> [F; T] {
        let mut state = *input;
        self.permutation_in_place(&mut state);
        state
    }

    /// Performs the Poseidon Permutation on the given state exactly as specified, without any optimization.
    pub fn permutation_plain_in_place(&self, state: &mut [F; T]) {
        let mut round_constants_full = self.round_constants_full.iter();

        // First set of full rounds
        for rc in round_constants_full.by_ref().take(ROUNDS_F / 2) {
            self.full_round(state, rc);
        }

        // Partial rounds
        for rc in self.round_constants_partial {
            self.partial_round(state, rc);
        }

        // Remaining full rounds
        for rc in round_constants_full {
            self.full_round(state, rc);
        }
    }

    /// Performs the Poseidon Permutation on the given state exactly as specified, without any optimization.
    pub fn permutation_plain(&self, input: &[F; T]) -> [F; T] {
        let mut state = *input;
        self.permutation_plain_in_place(&mut state);
        state
    }
}
