package com.sparrowwallet.drongo.wallet;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.time.Duration;

public class FiatRateTest {
    private static final String MAX_INTEGER_DIGITS = "9".repeat(24);

    @Test
    public void sourcesKeepTheOrderTheyAreStoredBy() {
        Assertions.assertArrayEquals(new FiatRate.Source[] {FiatRate.Source.USER, FiatRate.Source.IMPORTED, FiatRate.Source.RECORDED}, FiatRate.Source.values());
    }

    @Test
    public void normaliseReturnsAcceptedRatesAtScaleEight() {
        Assertions.assertEquals("0.00000000", FiatRate.normalise(BigDecimal.ZERO).toPlainString());
        Assertions.assertEquals("95000.12000000", FiatRate.normalise(new BigDecimal("95000.12")).toPlainString());
        Assertions.assertEquals("95000.00000000", FiatRate.normalise(new BigDecimal("9.5E4")).toPlainString());
        Assertions.assertEquals("0.12345679", FiatRate.normalise(new BigDecimal("0.123456785")).toPlainString());
        Assertions.assertEquals(MAX_INTEGER_DIGITS + ".00000000", FiatRate.normalise(new BigDecimal(MAX_INTEGER_DIGITS)).toPlainString());
        Assertions.assertEquals(MAX_INTEGER_DIGITS + ".99999999", FiatRate.normalise(new BigDecimal(MAX_INTEGER_DIGITS + ".999999994")).toPlainString());
        Assertions.assertEquals("0.00000001", FiatRate.normalise(new BigDecimal("5E-9")).toPlainString());
    }

    @Test
    public void normaliseRejectsRatesThatCannotBeStored() {
        Assertions.assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
            for(String rate : new String[] {"-1", "-0.00000001", "1" + "0".repeat(24), "1E999999999", "1E-999999999", "1E-20", "4E-9", MAX_INTEGER_DIGITS + ".999999999", "0E-999999999"}) {
                Assertions.assertThrows(IllegalArgumentException.class, () -> FiatRate.normalise(new BigDecimal(rate)), rate);
            }
        });

        Assertions.assertThrows(IllegalArgumentException.class, () -> FiatRate.normalise(null));
    }

    @Test
    public void everyRateIsHeldNormalised() {
        FiatRate fiatRate = new FiatRate(new BigDecimal("95000.1"), FiatRate.Source.USER);
        Assertions.assertEquals(8, fiatRate.rate().scale());
        Assertions.assertEquals(new FiatRate(new BigDecimal("95000.10"), FiatRate.Source.USER), fiatRate);
        Assertions.assertNotEquals(new FiatRate(new BigDecimal("95000.1"), FiatRate.Source.IMPORTED), fiatRate);

        Assertions.assertThrows(IllegalArgumentException.class, () -> new FiatRate(new BigDecimal("-1"), FiatRate.Source.USER));
        Assertions.assertThrows(IllegalArgumentException.class, () -> new FiatRate(BigDecimal.ONE, null));
    }

    @Test
    public void rateFromValueIgnoresTheSignOfTheValueAndTheAmount() {
        FiatRate spent = FiatRate.fromValue(new BigDecimal("-50"), -100_000L, FiatRate.Source.USER);
        Assertions.assertEquals("50000.00000000", spent.rate().toPlainString());
        Assertions.assertEquals(spent, FiatRate.fromValue(new BigDecimal("50"), -100_000L, FiatRate.Source.USER));
        Assertions.assertEquals(spent, FiatRate.fromValue(new BigDecimal("50"), 100_000L, FiatRate.Source.USER));
        Assertions.assertEquals(spent, FiatRate.fromValue(new BigDecimal("-50"), 100_000L, FiatRate.Source.USER));
    }

    @Test
    public void rateFromValueThatDoesNotTerminateIsRoundedToScaleEight() {
        Assertions.assertEquals("33.33333333", FiatRate.fromValue(new BigDecimal("100"), 300_000_000L, FiatRate.Source.USER).rate().toPlainString());
        Assertions.assertEquals("66.66666667", FiatRate.fromValue(new BigDecimal("200"), 300_000_000L, FiatRate.Source.USER).rate().toPlainString());
    }

    @Test
    public void zeroValueGivesAZeroRate() {
        FiatRate fiatRate = FiatRate.fromValue(new BigDecimal("0.00"), 100_000L, FiatRate.Source.USER);
        Assertions.assertEquals(0, fiatRate.rate().signum());
        Assertions.assertEquals("0.00000000", fiatRate.rate().toPlainString());
    }

    @Test
    public void rateFromValueRefusesWhatCannotBeStored() {
        Assertions.assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
            //A rate of 1e25 has more integer digits than can be stored
            Assertions.assertThrows(IllegalArgumentException.class, () -> FiatRate.fromValue(new BigDecimal("1E17"), 1L, FiatRate.Source.USER));
            Assertions.assertEquals("1" + "0".repeat(23) + ".00000000", FiatRate.fromValue(new BigDecimal("1E15"), 1L, FiatRate.Source.USER).rate().toPlainString());

            //A value that is not zero must not be recorded as a rate of zero
            Assertions.assertThrows(IllegalArgumentException.class, () -> FiatRate.fromValue(new BigDecimal("0.01"), Long.MAX_VALUE, FiatRate.Source.USER));
            Assertions.assertThrows(IllegalArgumentException.class, () -> FiatRate.fromValue(new BigDecimal("1E-20"), 100_000L, FiatRate.Source.USER));

            Assertions.assertThrows(IllegalArgumentException.class, () -> FiatRate.fromValue(new BigDecimal("50"), 0L, FiatRate.Source.USER));
            Assertions.assertThrows(IllegalArgumentException.class, () -> FiatRate.fromValue(new BigDecimal("1E999999999"), 1L, FiatRate.Source.USER));
            Assertions.assertThrows(IllegalArgumentException.class, () -> FiatRate.fromValue(new BigDecimal("1E-999999999"), 1L, FiatRate.Source.USER));
            Assertions.assertThrows(IllegalArgumentException.class, () -> FiatRate.fromValue(new BigDecimal("-1E999999999"), Long.MIN_VALUE, FiatRate.Source.USER));
            Assertions.assertThrows(IllegalArgumentException.class, () -> FiatRate.fromValue(null, 1L, FiatRate.Source.USER));
        });
    }
}
