package com.sparrowwallet.drongo.wallet;

import com.sparrowwallet.drongo.protocol.Sha256Hash;
import com.sparrowwallet.drongo.protocol.Transaction;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Currency;

/**
 * The price of one bitcoin in a fiat currency recorded for a wallet transaction, in place of the rate an exchange source reports for the date of the transaction.
 * The rate is never negative, and always has a scale of {@link #SCALE} and at most {@link #MAX_INTEGER_DIGITS} integer digits. A rate of zero is a recorded rate, and not the absence of one.
 */
public record FiatRate(BigDecimal rate, Source source) {
    public static final int SCALE = 8;
    public static final int MAX_INTEGER_DIGITS = 24;

    private static final int MAX_SCALE = 40;
    private static final int MAX_VALUE_INTEGER_DIGITS = 40;

    public FiatRate {
        rate = normalise(rate);
        if(source == null) {
            throw new IllegalArgumentException("A fiat rate requires a source");
        }
    }

    /**
     * Where a recorded rate came from. Stored by ordinal, so the order of the values cannot change.
     */
    public enum Source {
        USER, IMPORTED, RECORDED
    }

    public record Key(Sha256Hash txid, Currency currency) {
        public Key {
            if(txid == null || currency == null) {
                throw new IllegalArgumentException("A fiat rate key requires a txid and a currency");
            }
        }
    }

    /**
     * Returns the rate at the scale every recorded rate is held and stored at.
     *
     * @throws IllegalArgumentException if the rate is negative, has too many digits to store, or is too small to be told apart from zero once rounded
     */
    public static BigDecimal normalise(BigDecimal rate) {
        if(rate == null) {
            throw new IllegalArgumentException("A fiat rate requires a rate");
        }

        if(rate.signum() < 0) {
            throw new IllegalArgumentException("A fiat rate cannot be negative");
        }

        //The scale and number of digits are checked before rounding, which for a very large or very small exponent would not complete
        checkDigits(rate, MAX_INTEGER_DIGITS);

        BigDecimal normalised = rate.setScale(SCALE, RoundingMode.HALF_UP);
        if(rate.signum() != 0 && normalised.signum() == 0) {
            throw new IllegalArgumentException("Fiat rate is too small");
        }

        //Rounding can carry into a further integer digit
        checkDigits(normalised, MAX_INTEGER_DIGITS);

        return normalised;
    }

    /**
     * Returns the rate implied by the fiat value of an amount in satoshis. The sign of both the value and the amount is ignored.
     *
     * @throws IllegalArgumentException if the amount is zero, or the implied rate cannot be recorded
     */
    public static FiatRate fromValue(BigDecimal value, long amount, Source source) {
        if(value == null) {
            throw new IllegalArgumentException("A fiat value is required");
        }

        if(amount == 0) {
            throw new IllegalArgumentException("A fiat rate cannot be derived from a zero amount");
        }

        //No larger value can give a rate that can be recorded for any amount
        checkDigits(value, MAX_VALUE_INTEGER_DIGITS);

        BigDecimal rate = value.abs().multiply(BigDecimal.valueOf(Transaction.SATOSHIS_PER_BITCOIN)).divide(BigDecimal.valueOf(amount).abs(), SCALE, RoundingMode.HALF_UP);
        if(value.signum() != 0 && rate.signum() == 0) {
            throw new IllegalArgumentException("Fiat value is too small for the amount");
        }

        return new FiatRate(rate, source);
    }

    private static void checkDigits(BigDecimal number, int maxIntegerDigits) {
        if(number.scale() < -maxIntegerDigits || number.scale() > MAX_SCALE || number.precision() - number.scale() > maxIntegerDigits) {
            throw new IllegalArgumentException("Fiat rate has too many digits");
        }
    }
}
