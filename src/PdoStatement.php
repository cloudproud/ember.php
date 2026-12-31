<?php

namespace Ember;

/**
 * The statements of a PDO connection that {@see Client::watch()} watches: what each did with which records, for the request
 * in progress. Every method does exactly what PDO's own does. It only looks at what the service itself fetches, and never
 * fetches, buffers or asks the driver for anything.
 *
 * @internal
 */
class PdoStatement extends \PDOStatement
{
    /** @var bool */
    private $emberMysql;
    /** @var bool the driver says how many rows a query gave; SQLite says what the last change was */
    private $emberCounts;
    /** @var array values bound so far, by position from 0 or by name; those of bindParam() are references */
    private $emberBound = [];
    /** @var Access|null what the last execution adds its rows to, null once nothing more counts */
    private $emberAccess;
    /** @var int */
    private $emberAt = 0;
    /** @var int rows the service fetched of the last execution */
    private $emberFetched = 0;
    /** @var bool a further row is still of interest, not only their count */
    private $emberRows = false;
    /** @var string[]|null|false names of the columns by position, false when the driver would ask the server for them, null before they are needed */
    private $emberNames;
    /** @var bool the rows are counted as they are fetched: the driver did not say how many there are */
    private $emberCount = false;

    /** PDO calls it after `prepare()`, and in `query()` once the statement ran. */
    protected function __construct(bool $mysql, bool $counts)
    {
        $this->emberMysql = $mysql;
        $this->emberCounts = $counts;
        if ($this->errorCode() === '00000') {
            $this->emberRan($this->emberBound);
        }
    }

    #[\ReturnTypeWillChange]
    public function bindValue($param, $value, $type = \PDO::PARAM_STR)
    {
        $bound = parent::bindValue($param, $value, $type);
        if ($bound) {
            $param = \is_int($param) ? $param - 1 : $param;
            unset($this->emberBound[$param]); // else it writes to what bindParam() bound
            $this->emberBound[$param] = $value;
        }
        return $bound;
    }

    #[\ReturnTypeWillChange]
    public function bindParam($param, &$var, $type = \PDO::PARAM_STR, $maxLength = 0, $driverOptions = null)
    {
        $bound = parent::bindParam($param, $var, $type, $maxLength, $driverOptions);
        if ($bound) {
            $this->emberBound[\is_int($param) ? $param - 1 : $param] = &$var;
        }
        return $bound;
    }

    #[\ReturnTypeWillChange]
    public function execute($params = null)
    {
        $this->emberAccess = null;
        $ran = parent::execute($params);
        if (\is_array($params)) {
            $this->emberBound = $params; // as PDO does
        }
        if ($ran) {
            $this->emberRan($this->emberBound);
        }
        return $ran;
    }

    #[\ReturnTypeWillChange]
    public function fetch($mode = 0, $cursorOrientation = \PDO::FETCH_ORI_NEXT, $cursorOffset = 0)
    {
        $row = parent::fetch($mode, $cursorOrientation, $cursorOffset);
        if ($this->emberAccess !== null && $row !== false) {
            $this->emberRow($row);
        }
        return $row;
    }

    #[\ReturnTypeWillChange]
    public function fetchObject($class = 'stdClass', $constructorArgs = [])
    {
        $row = parent::fetchObject($class, $constructorArgs);
        if ($this->emberAccess !== null && $row !== false) {
            $this->emberRow($row);
        }
        return $row;
    }

    #[\ReturnTypeWillChange]
    public function fetchColumn($column = 0)
    {
        $value = parent::fetchColumn($column);
        if ($this->emberAccess !== null && $value !== false) {
            $this->emberRow(null);
        }
        return $value;
    }

    #[\ReturnTypeWillChange]
    public function fetchAll($mode = 0, $class = null, $constructorArgs = null, ...$args)
    {
        // PHP 7.4 names three parameters, PHP 8 one and any number after it.
        $rows = parent::fetchAll(...\func_get_args());
        if ($this->emberAccess !== null && \is_array($rows)) {
            $this->emberAll($rows, $mode);
        }
        return $rows;
    }

    /** From PHP 8. Before it, PDO iterates without a method, so only the statement counts and none of its rows. */
    public function getIterator(): \Iterator
    {
        foreach (parent::getIterator() as $key => $row) {
            if ($this->emberAccess !== null) {
                $this->emberRow($row);
            }
            yield $key => $row;
        }
    }

    #[\ReturnTypeWillChange]
    public function nextRowset()
    {
        $this->emberAccess = null;
        return parent::nextRowset();
    }

    private function emberRan(array $bound): void
    {
        $this->emberAccess = null;
        $access = Client::access();
        if ($access === null) {
            return;
        }
        try {
            $rows = $this->columnCount() > 0;
            $count = $this->emberCounts || !$rows ? $this->rowCount() : 0;
            $at = $access->statement($this->queryString, $this->emberMysql, $bound, $count);
            if ($at !== null && $rows) {
                [$this->emberAccess, $this->emberAt, $this->emberFetched] = [$access, $at, 0];
                [$this->emberRows, $this->emberCount, $this->emberNames] = [true, $count < 1, null];
            }
        } catch (\Throwable $e) {
        }
    }

    private function emberRow($row): void
    {
        try {
            ++$this->emberFetched;
            if ($this->emberRows) {
                $this->emberRows = $this->emberGive($row, $this->columnCount());
            }
            if ($this->emberCount) {
                $this->emberAccess->count($this->emberAt, $this->emberFetched);
            } elseif (!$this->emberRows) {
                $this->emberAccess = null;
            }
        } catch (\Throwable $e) {
            $this->emberAccess = null;
        }
    }

    /** @return bool whether another row would count */
    private function emberGive($row, int $columns, bool $taken = false): bool
    {
        // By position a row has every column, with FETCH_BOTH beside its names, of which two can be the same.
        if (!$taken && \is_array($row) && \array_key_exists(0, $row) && \count($row) < 2 * $columns) {
            $values = [];
            for ($i = 0; $i < $columns && \array_key_exists($i, $row); ++$i) {
                $values[] = $row[$i];
            }
            if ($i === $columns && ($names = $this->emberNames($columns))) {
                return $this->emberAccess->values($this->emberAt, $values, $names);
            }
        }
        return $this->emberAccess->row($this->emberAt, $row, $columns, $taken);
    }

    /** @return string[]|false */
    private function emberNames(int $columns)
    {
        if ($this->emberNames === null) {
            $this->emberNames = false;
            // PostgreSQL's driver asks the server for the names of the tables with them.
            if ($this->emberMysql || !$this->emberCounts) {
                $names = [];
                for ($i = 0; $i < $columns; ++$i) {
                    $names[] = (string) ($this->getColumnMeta($i)['name'] ?? '');
                }
                $this->emberNames = $names;
            }
        }
        return $this->emberNames;
    }

    private function emberAll(array $rows, $mode): void
    {
        try {
            // The first column is not in the rows when it is the group, the key or the class. PHP 8.5 renumbered these.
            $unique = ($mode & \PDO::FETCH_UNIQUE) === \PDO::FETCH_UNIQUE;
            $lists = !$unique && ($mode & \PDO::FETCH_GROUP) !== 0 ? $rows : [$rows];
            $taken = ($mode & (\PDO::FETCH_GROUP | \PDO::FETCH_UNIQUE | \PDO::FETCH_CLASSTYPE)) !== 0;
            // What a function of the service made of a row is none.
            $this->emberRows = $this->emberRows && ($mode & 15) !== \PDO::FETCH_FUNC;
            $columns = $this->columnCount() - (int) $taken;
            foreach ($lists as $list) {
                $this->emberFetched += \count($list);
                foreach ($list as $row) {
                    if (!$this->emberRows) {
                        break;
                    }
                    $this->emberRows = $this->emberGive($row, $columns, $taken);
                }
            }
            if ($this->emberCount) {
                $this->emberAccess->count($this->emberAt, $this->emberFetched);
            }
        } catch (\Throwable $e) {
        }
        $this->emberAccess = null; // nothing is left to fetch
    }
}
