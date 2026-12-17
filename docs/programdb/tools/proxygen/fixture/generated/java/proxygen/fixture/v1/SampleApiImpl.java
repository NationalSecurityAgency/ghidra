// 生成物，禁止手改。来源：ghidra.proxy.manifest/1 sha256=841205fb160f5681011b7d724ba0393193491d7093973431a22f7c8d4d37471b
// proxygen six-tuple: manifest=841205fb160f5681011b7d724ba0393193491d7093973431a22f7c8d4d37471b plan=53cf0538eabf2259019632541b39015847eff42d219aabb08a82e3f408f4d927 type-map=9fb0550458e495adb81c969c7f0b18d58de54a18ba16f34865ee13e499cb8ddf templates=ec20357328815e85890aa97c1bbd1cea1657f3b23f65a10427a16c003b40512a generator=proxygen/1.0.0 jdk=25
// class=proxygen.fixture.v1.SampleApiImpl mode=proxy base=proxygen.fixture.v1.SampleApiBase helper=proxygen.fixture.v1.ProxyRuntime
package proxygen.fixture.v1;

public class SampleApiImpl<K, V> extends proxygen.fixture.v1.SampleApiBase<K, V> implements proxygen.fixture.v1.SampleApi<K, V> {

	public static final java.lang.String TAG = "sample";

	public long total;

	public SampleApiImpl(long handle) {
		super(handle);
	}

	@Override
	public V get(K key) throws java.io.IOException {
		throw new UnsupportedOperationException("T1 proxy not wired: proxygen.fixture.v1.SampleApiImpl#get(Ljava/lang/Object;)Ljava/lang/Object;");
	}

	@Override
	public V get(K key, int index) throws java.io.IOException {
		throw new UnsupportedOperationException("T1 proxy not wired: proxygen.fixture.v1.SampleApiImpl#get(Ljava/lang/Object;I)Ljava/lang/Object;");
	}

	@Override
	public <T extends java.lang.Comparable<T>> T max(T a, T b) {
		throw new UnsupportedOperationException("T1 proxy not wired: proxygen.fixture.v1.SampleApiImpl#max(Ljava/lang/Comparable;Ljava/lang/Comparable;)Ljava/lang/Comparable;");
	}

	@Override
	public void put(K key, V value, byte[] payload) throws java.io.IOException, java.lang.InterruptedException {
		throw new UnsupportedOperationException("T1 proxy not wired: proxygen.fixture.v1.SampleApiImpl#put(Ljava/lang/Object;Ljava/lang/Object;[B)V");
	}

	@Override
	public long size() {
		return proxygen.fixture.v1.ProxyRuntime.size(handle);
	}

	@Override
	public java.util.List<V> values() {
		throw new UnsupportedOperationException("T1 proxy not wired: proxygen.fixture.v1.SampleApiImpl#values()Ljava/util/List;");
	}

	public static final class Entry {

		public long key;

		public Entry(long key) {
			throw new UnsupportedOperationException("T1 proxy not wired: proxygen.fixture.v1.SampleApiImpl.Entry#<init>(J)V");
		}

	}

}
