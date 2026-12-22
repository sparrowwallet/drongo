package com.sparrowwallet.drongo;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.List;

public class IOUtilsTest {
    @Test
    public void getLines() {
        Assertions.assertEquals(List.of("one", "", "two\tthree"), IOUtils.getLines("one\n\ntwo\tthree\n"));
        Assertions.assertEquals(List.of("one", "two"), IOUtils.getLines("one\r\ntwo\r\n"));
        Assertions.assertEquals(List.of("one", "\u91D1\u5EAB \u00E9"), IOUtils.getLines("\uFEFFone\n\u91D1\u5EAB \u00E9"));
        Assertions.assertEquals(List.of("one", "", ""), IOUtils.getLines("one\n\r\n\n"));
        Assertions.assertEquals(List.of(""), IOUtils.getLines(""));
        for(String text : new String[] {"one\rtwo", "one\r\r\ntwo", "one\u000Btwo", "one\u0085two", "one\u0000", "one\u007F", "one\u2028two", "one\u2029two"}) {
            Assertions.assertThrows(IllegalArgumentException.class, () -> IOUtils.getLines(text));
        }
    }
}
