use ip_lattice::reassembly::{Assembly, FragmentRange};
use mem_materia::native::SlabPool;
use std::alloc::Layout;
use std::hint::black_box;
use std::time::Instant;

fn assemble(buffer: &mut [u8], count: usize, source: &[u8; 1024]) {
    let mut assembly = Assembly::<32>::new(buffer);
    for index in (0..count).rev() {
        let range = FragmentRange::new((index * 128) as u16, 1024, index + 1 < count, count * 1024)
            .unwrap();
        assembly.insert(range, black_box(source)).unwrap();
    }
    black_box(assembly.complete().unwrap());
}

fn measure(label: &str, count: usize, mut operation: impl FnMut()) {
    const ITERATIONS: u32 = 50_000;
    for _ in 0..1000 {
        operation();
    }
    let mut samples = [0.0; 7];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            operation();
        }
        *sample = start.elapsed().as_secs_f64() * 1e9 / f64::from(ITERATIONS);
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "{label:20} {count:2} fragments median {:.2} ns/op min {:.2} max {:.2}",
        samples[3], samples[0], samples[6]
    );
}

fn main() {
    let source = [42; 1024];
    let mut stack = [0; 32768];
    let pool = SlabPool::new(Layout::from_size_align(32768, 64).unwrap(), 1).unwrap();
    for count in [2, 4, 8, 16, 32] {
        measure("stack reuse", count, || {
            assemble(black_box(&mut stack), count, &source);
        });
        {
            let mut lease = pool.try_acquire().unwrap();
            measure("slab reuse", count, || {
                assemble(black_box(lease.as_mut()), count, &source);
            });
        }
        measure("slab checkout", count, || {
            let mut lease = pool.try_acquire().unwrap();
            assemble(black_box(lease.as_mut()), count, &source);
        });
    }
}
