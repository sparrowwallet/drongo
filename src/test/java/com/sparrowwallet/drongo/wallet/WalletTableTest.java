package com.sparrowwallet.drongo.wallet;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class WalletTableTest {
    @Test
    public void insertedColumnKeepsTheWidthsAndTheSortOfTheOthers() {
        Double[] widths = new Double[] {150.0, 300.0, 120.0, 130.0};

        WalletTable sortedAfter = new WalletTable(TableType.TRANSACTIONS, widths, 3, SortDirection.ASCENDING).insertColumn(3, 100.0);
        Assertions.assertArrayEquals(new Double[] {150.0, 300.0, 120.0, 100.0, 130.0}, sortedAfter.getWidths());
        Assertions.assertEquals(new WalletTable.Sort(4, SortDirection.ASCENDING), sortedAfter.getSort());
        Assertions.assertEquals(TableType.TRANSACTIONS, sortedAfter.getTableType());
        Assertions.assertArrayEquals(new Double[] {150.0, 300.0, 120.0, 130.0}, widths);

        WalletTable sortedBefore = new WalletTable(TableType.TRANSACTIONS, widths, 2, SortDirection.DESCENDING).insertColumn(3, 100.0);
        Assertions.assertArrayEquals(new Double[] {150.0, 300.0, 120.0, 100.0, 130.0}, sortedBefore.getWidths());
        Assertions.assertEquals(new WalletTable.Sort(2, SortDirection.DESCENDING), sortedBefore.getSort());

        WalletTable sortedFirst = new WalletTable(TableType.TRANSACTIONS, widths, 0, SortDirection.DESCENDING);
        Assertions.assertArrayEquals(new Double[] {100.0, 150.0, 300.0, 120.0, 130.0}, sortedFirst.insertColumn(0, 100.0).getWidths());
        Assertions.assertArrayEquals(new Double[] {150.0, 300.0, 120.0, 130.0, 100.0}, sortedFirst.insertColumn(4, 100.0).getWidths());
        Assertions.assertNull(new WalletTable(TableType.TRANSACTIONS, null, 3, SortDirection.DESCENDING).insertColumn(3, 100.0).getWidths());
    }
}
